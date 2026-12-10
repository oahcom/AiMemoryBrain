//! Durable producer admission primitives for the Memory Compiler.
//!
//! This crate implements the E-side lifecycle and the admission business rules.
//! Persistence and transaction execution are injected through
//! `memory_event_store::admission::AdmissionLedgerPort`; this module never owns
//! a connection, never names SQL and never sees a backend error type. It does
//! not claim to be the D-authoritative producer ledger or to provide a
//! cross-service D/Storage visibility transaction.

use memory_domain::{
    is_rfc3339_utc, is_sha256_hex, AttestorData, AttestorRef, AuthorizationDecisionData,
    AuthorizationDecisionKind, AuthorizationDecisionRef, CanonicalCommitData, CanonicalCommitRef,
    IssuerId, OpaqueId, ScopeRef, DEV_BASELINE_ISSUER, I_DEV_BASELINE_ATTESTOR,
    I_DEV_BASELINE_ISSUER,
};
use memory_event_store::admission::{
    AdmissionLedgerPort, AdmissionPortError, AttestationRow, AuthorizationDecisionRow,
    CanonicalCommitRow, DependencyEdgeRow, DependencyInsert,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

/// E-side lifecycle state defined by compiler admission specification §2.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WorkState {
    Received,
    Validating,
    Accepted,
    DRegistrationPending,
    Registered,
    Queued,
    Leased,
    Running,
    CandidatePrivate,
    StagedPrivate,
    DependencyRegistrationPending,
    DependencyRegistered,
    PreparedHidden,
    PublicationGatePending,
    Published,
    RetryQueued,
    DlqParked,
    SuppressedQuarantined,
    Rejected,
    Cancelled,
    UnknownReconciliation,
    Terminal,
}

/// D barrier interpretation for each E lifecycle state, per §3.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BarrierMeaning {
    NoAdmissionImplied,
    RegistrationOutcomeMustBeResolved,
    DurableRegistrationOpen,
    DurableRegistrationOpenLeaseTelemetry,
    DurableRegistrationOpenExecutionTelemetry,
    DurableRegistrationOpenPrivateStaging,
    DependencyInventoryMustBeComplete,
    DependenciesDurableArtifactHidden,
    PublicationDecisionPendingArtifactHidden,
    PublicationReceiptDurable,
    NonTerminalReplayRemainsPossible,
    SuppressedNoPublicationEvidenceRequired,
    TerminalEvidenceRequiresDValidation,
    OutcomeUnknownFailClosed,
}

/// Errors returned by state, registration and publication operations.
#[derive(Debug)]
pub enum AdmissionError {
    /// The injected admission ledger port failed.
    Port(AdmissionPortError),
    Serialization(serde_json::Error),
    InvalidInput(&'static str),
    InvalidTransition {
        from: WorkState,
        to: WorkState,
    },
    IdempotencyConflict,
    CrossPrincipalReplay,
    ProducerAlreadyRegistered,
    ProducerNotRegistered {
        producer_id: String,
    },
    NotFound,
    DependencySetIncomplete,
    StaleFence {
        expected: u64,
        actual: u64,
    },
    StaleProtocol {
        expected: u64,
        actual: u64,
    },
    ReceiptMismatch,
    /// Canonical commit validation could not establish authority. §4.2 of
    /// `D-OWNER-DECISION-CANONICAL-COMMIT-001`: a missing or unreadable record
    /// is an authority failure, never `Ok(false)`.
    CanonicalCommit(CanonicalCommitValidationError),
    /// Authorization decision validation could not establish a matching
    /// durable I record.
    AuthorizationDecision(AuthorizationDecisionValidationError),
}

impl std::fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Port(e) => write!(f, "admission ledger port error: {e:?}"),
            Self::Serialization(e) => write!(f, "admission serialization error: {e}"),
            Self::InvalidInput(s) => write!(f, "invalid admission input: {s}"),
            Self::InvalidTransition { from, to } => {
                write!(f, "illegal work transition: {from:?} -> {to:?}")
            }
            Self::IdempotencyConflict => {
                write!(f, "idempotency key reused with a different digest")
            }
            Self::CrossPrincipalReplay => write!(
                f,
                "producer work item replayed by a different principal: cross-principal replay rejected"
            ),
            Self::ProducerAlreadyRegistered => write!(f, "producer is already registered"),
            Self::ProducerNotRegistered { producer_id } => {
                write!(f, "producer is not registered: {producer_id}")
            }
            Self::NotFound => write!(f, "admission receipt or work item not found"),
            Self::DependencySetIncomplete => write!(f, "dependency registration set is incomplete"),
            Self::StaleFence { expected, actual } => write!(
                f,
                "stale fence generation: observed {expected}, current {actual}"
            ),
            Self::StaleProtocol { expected, actual } => write!(
                f,
                "stale admission protocol sequence: observed {expected}, current {actual}"
            ),
            Self::ReceiptMismatch => write!(
                f,
                "dependency receipt set does not match the registered artifact"
            ),
            Self::CanonicalCommit(e) => write!(f, "canonical commit not established: {e}"),
            Self::AuthorizationDecision(e) => {
                write!(f, "authorization decision not established: {e}")
            }
        }
    }
}
impl std::error::Error for AdmissionError {}
impl From<AdmissionPortError> for AdmissionError {
    fn from(value: AdmissionPortError) -> Self {
        Self::Port(value)
    }
}
impl From<serde_json::Error> for AdmissionError {
    fn from(value: serde_json::Error) -> Self {
        Self::Serialization(value)
    }
}

/// Producer work registration request, carrying the minimum §4.1 identity,
/// lineage, scope, cursor, authorization and idempotency evidence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProducerRegistrationRequest {
    pub producer_work_item_id: OpaqueId,
    pub producer_class: String,
    pub producer_identity: OpaqueId,
    pub source_refs: Vec<OpaqueId>,
    pub source_lineage_digest: String,
    pub scope_refs: Vec<ScopeRef>,
    pub operation_id: OpaqueId,
    pub correlation_id: OpaqueId,
    pub causation_id: Option<OpaqueId>,
    /// Caller-supplied cursor, persisted without validation. Its presence is not
    /// evidence that a canonical commit was confirmed (D6.3).
    pub admission_canonical_commit_cursor: Option<OpaqueId>,
    /// The reference the cursor selects. Only an issued reference can validate,
    /// and only against the durable `canonical_commits` row. Rows written before
    /// this field existed decode as `pending_d()`, which never validates (§6).
    #[serde(default = "pending_canonical_commit_ref")]
    pub canonical_commit_ref: CanonicalCommitRef,
    pub observed_fence_cursor: OpaqueId,
    pub permission_epoch: OpaqueId,
    pub request_digest: String,
    pub producer_schema_version: String,
}

/// Durable local receipt corresponding to §4.1.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProducerRegistrationReceipt {
    pub receipt_id: OpaqueId,
    pub producer_work_item_id: OpaqueId,
    pub request_digest: String,
    pub ledger_sequence: u64,
    pub disposition: RegistrationDisposition,
}

/// Admission disposition stored in the producer receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RegistrationDisposition {
    Accepted,
    Rejected,
}

/// One dependency edge request for a derived artifact, per §4.2.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DependencyRegistrationRequest {
    pub dependency_registration_id: OpaqueId,
    pub artifact_ref: OpaqueId,
    pub artifact_version: OpaqueId,
    pub producer_work_item_id: OpaqueId,
    pub derivation_run_id: OpaqueId,
    pub source_ref: OpaqueId,
    pub source_version: Option<OpaqueId>,
    pub provenance_ref: OpaqueId,
    pub scope_refs: Vec<ScopeRef>,
    pub lineage_digest: String,
    pub required_dependency_count: u32,
    pub request_digest: String,
}

/// Durable local receipt for one dependency edge, per §4.2.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DependencyRegistrationReceipt {
    pub receipt_id: OpaqueId,
    pub dependency_registration_id: OpaqueId,
    pub artifact_ref: OpaqueId,
    pub artifact_version: OpaqueId,
    pub request_digest: String,
}

/// Final gate request, per §4.3. The protocol sequence and fence generation
/// are separate typed observations; neither is a PermissionEpoch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PublicationGateRequest {
    pub publication_operation_id: OpaqueId,
    pub artifact_ref: OpaqueId,
    pub artifact_version: OpaqueId,
    pub producer_work_item_id: OpaqueId,
    pub derivation_run_id: OpaqueId,
    pub attempt_id: OpaqueId,
    pub lease_id: OpaqueId,
    pub dependency_receipt_ids: Vec<OpaqueId>,
    pub permission_epoch: OpaqueId,
    pub observed_fence_generation: u64,
    pub observed_protocol_sequence: u64,
    pub scope_refs: Vec<ScopeRef>,
    pub request_digest: String,
}

/// Why a canonical commit could not be established (§4.2 of
/// `D-OWNER-DECISION-CANONICAL-COMMIT-001`).
///
/// Every variant maps to `Err` at the validator boundary. `Ok(false)` is
/// reserved for exactly one case: a readable record whose subject digest does
/// not equal the expected one.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CanonicalCommitValidationError {
    /// The reference is `pending_d()`; it carries no commit evidence.
    PendingReference,
    /// The cursor is a lookup selector and must name the reference's commit.
    CursorMismatch,
    /// No durable `canonical_commits` row exists for the commit id.
    RecordMissing,
    /// The stored row exists but is not a well-formed record.
    RecordMalformed,
    /// A stored field differs from the reference it is supposed to back.
    RecordMismatch(&'static str),
    /// The issuer is not the dev-baseline trust anchor.
    UnsupportedIssuer,
    /// The database could not be read.
    ReadFailed,
}

impl std::fmt::Display for CanonicalCommitValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PendingReference => write!(f, "reference is pending"),
            Self::CursorMismatch => write!(f, "cursor does not select the reference's commit"),
            Self::RecordMissing => write!(f, "no durable canonical commit record"),
            Self::RecordMalformed => write!(f, "canonical commit record is malformed"),
            Self::RecordMismatch(field) => {
                write!(f, "canonical commit record disagrees on {field}")
            }
            Self::UnsupportedIssuer => write!(f, "issuer is not on the dev-baseline allowlist"),
            Self::ReadFailed => write!(f, "canonical commit record is unreadable"),
        }
    }
}

impl std::error::Error for CanonicalCommitValidationError {}

/// Why a durable authorization decision could not be validated.
///
/// Missing and unreadable records are errors, never `Ok(false)`.
/// `Ok(false)` is reserved exclusively for a matching record whose
/// subject digest differs from the expected digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorizationDecisionValidationError {
    /// The reference does not carry issued decision data.
    PendingReference,
    /// No durable authorization decision row exists.
    RecordMissing,
    /// The stored row is not a well-formed record.
    RecordMalformed,
    /// A stored field differs from the issued reference.
    RecordMismatch(&'static str),
    /// The issuer is not the I dev-baseline trust anchor.
    UnsupportedIssuer,
    /// The database could not be read.
    ReadFailed,
}

impl std::fmt::Display for AuthorizationDecisionValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PendingReference => write!(f, "reference is pending"),
            Self::RecordMissing => {
                write!(f, "no durable authorization decision record")
            }
            Self::RecordMalformed => {
                write!(f, "authorization decision record is malformed")
            }
            Self::RecordMismatch(field) => {
                write!(f, "authorization decision record disagrees on {field}")
            }
            Self::UnsupportedIssuer => {
                write!(f, "issuer is not on the I dev-baseline allowlist")
            }
            Self::ReadFailed => {
                write!(f, "authorization decision record is unreadable")
            }
        }
    }
}

impl std::error::Error for AuthorizationDecisionValidationError {}

/// Why an attestor could not be established from its durable I-side record.
///
/// A subject digest mismatch is an authority error here, not a boolean
/// disposition: unlike an authorization decision, an attestation has no
/// `Ok(false)` outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AttestorValidationError {
    /// The reference does not carry issued attestation data.
    PendingReference,
    /// No durable attestation row exists.
    RecordMissing,
    /// The stored row is not a well-formed record.
    RecordMalformed,
    /// A stored field differs from the issued reference, or from the expected
    /// subject digest.
    RecordMismatch(&'static str),
    /// The issuer is not the I dev-baseline trust anchor.
    UnsupportedIssuer,
    /// The database could not be read.
    ReadFailed,
}

impl std::fmt::Display for AttestorValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PendingReference => write!(f, "attestor reference is pending"),
            Self::RecordMissing => write!(f, "no durable attestation record"),
            Self::RecordMalformed => write!(f, "attestation record is malformed"),
            Self::RecordMismatch(field) => {
                write!(f, "attestation record disagrees on {field}")
            }
            Self::UnsupportedIssuer => {
                write!(
                    f,
                    "attestation issuer is not on the I dev-baseline allowlist"
                )
            }
            Self::ReadFailed => write!(f, "attestation record is unreadable"),
        }
    }
}

impl std::error::Error for AttestorValidationError {}

/// Durable publication decision bound to the exact artifact, dependencies,
/// fence generation and permission epoch, per §4.3.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PublicationReceipt {
    pub receipt_id: OpaqueId,
    pub publication_operation_id: OpaqueId,
    pub artifact_ref: OpaqueId,
    pub artifact_version: OpaqueId,
    pub producer_work_item_id: OpaqueId,
    pub dependency_receipt_ids: Vec<OpaqueId>,
    pub fence_generation: u64,
    pub permission_epoch: OpaqueId,
    pub protocol_sequence: u64,
    pub visible: bool,
}

/// Result of a local fence-installation compare-and-swap, used to make the
/// local serialization boundary explicit in tests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FenceInstallReceipt {
    pub fence_generation: u64,
    pub protocol_sequence: u64,
}

/// Compiler-side admission business rules.
///
/// This type owns validation, idempotency, lifecycle transitions, record
/// decoding and publication decisions. It does not own storage, connections,
/// SQL schema or transaction lifecycle.
///
/// TEMPORARY RT-19 stage-3 transaction shape: business operations run through
/// `AdmissionLedgerPort::with_immediate_tx`. The callback delegates transaction
/// creation and commit/rollback to the injected adapter; individual
/// `AdmissionTx` methods never open a nested transaction. This is the Stage 2
/// single-owner form, not a new permanent contract: convergence replaces it
/// with the UoW-associated `WriteTx` trait and deletes `with_immediate_tx`.
pub struct AdmissionLedger<L: AdmissionLedgerPort> {
    inner: L,
}

impl<L: AdmissionLedgerPort> AdmissionLedger<L> {
    pub fn new(inner: L) -> Self {
        Self { inner }
    }

    pub fn into_inner(self) -> L {
        self.inner
    }

    pub fn port(&self) -> &L {
        &self.inner
    }

    pub fn port_mut(&mut self) -> &mut L {
        &mut self.inner
    }

    pub fn initialize(&mut self) -> Result<(), AdmissionError> {
        self.inner.initialize()?;
        Ok(())
    }

    /// Persist a legal lifecycle transition, rejecting all edges outside §2.
    pub fn transition_work_state(
        &mut self,
        work_item_id: &OpaqueId,
        next: WorkState,
    ) -> Result<(), AdmissionError> {
        self.inner
            .with_immediate_tx(|tx| -> Result<(), AdmissionError> {
                let row = tx
                    .producer_work(work_item_id.as_str())?
                    .ok_or(AdmissionError::NotFound)?;
                let current: WorkState = decode(&row.state_json)?;
                if !legal_transition(current, next) {
                    return Err(AdmissionError::InvalidTransition {
                        from: current,
                        to: next,
                    });
                }
                tx.update_producer_work_state(work_item_id.as_str(), &encode(&next)?)?;
                Ok(())
            })
    }

    /// Register a producer identity independently from admitting any work item.
    /// Repeated registration is an explicit error, even when the digest matches.
    pub fn register_producer(
        &mut self,
        producer_id: &OpaqueId,
        registry_digest: &str,
    ) -> Result<(), AdmissionError> {
        if registry_digest.trim().is_empty() {
            return Err(AdmissionError::InvalidInput("producer registry digest"));
        }
        let registered_at = timestamp_unix_nanos().to_string();
        match self
            .inner
            .insert_producer(producer_id.as_str(), &registered_at, registry_digest)
        {
            Ok(()) => Ok(()),
            Err(AdmissionPortError::UniqueConflict) => {
                Err(AdmissionError::ProducerAlreadyRegistered)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Whether a producer identity has an independent registry row.
    pub fn is_producer_registered(&self, producer_id: &OpaqueId) -> Result<bool, AdmissionError> {
        Ok(self.inner.is_producer_registered(producer_id.as_str())?)
    }

    /// Register one logical ProducerWorkItem idempotently, as required by §4.1.
    pub fn register_producer_work(
        &mut self,
        request: ProducerRegistrationRequest,
    ) -> Result<ProducerRegistrationReceipt, AdmissionError> {
        self.inner.with_immediate_tx(
            |tx| -> Result<ProducerRegistrationReceipt, AdmissionError> {
                if !tx.is_producer_registered(request.producer_identity.as_str())? {
                    return Err(AdmissionError::ProducerNotRegistered {
                        producer_id: request.producer_identity.as_str().to_owned(),
                    });
                }
                validate_producer_request(&request)?;
                if let Some(existing) = tx.producer_work(request.producer_work_item_id.as_str())? {
                    if existing.request_digest != request.request_digest {
                        return Err(AdmissionError::IdempotencyConflict);
                    }
                    let existing_request: ProducerRegistrationRequest =
                        decode(&existing.request_json)?;
                    if existing_request.producer_identity != request.producer_identity {
                        return Err(AdmissionError::CrossPrincipalReplay);
                    }
                    if existing_request.scope_refs != request.scope_refs
                        || existing_request.source_refs != request.source_refs
                        || existing_request.producer_class != request.producer_class
                    {
                        return Err(AdmissionError::IdempotencyConflict);
                    }
                    return decode(&existing.receipt_json);
                }
                let sequence = tx.insert_producer_work(
                    request.producer_work_item_id.as_str(),
                    &request.request_digest,
                    &encode(&request)?,
                    &encode(&WorkState::Accepted)?,
                )?;
                let receipt = ProducerRegistrationReceipt {
                    receipt_id: OpaqueId::new(format!("producer-registration:{sequence}"))
                        .map_err(|_| AdmissionError::InvalidInput("receipt id"))?,
                    producer_work_item_id: request.producer_work_item_id.clone(),
                    request_digest: request.request_digest.clone(),
                    ledger_sequence: sequence,
                    disposition: RegistrationDisposition::Accepted,
                };
                tx.update_producer_work_receipt(
                    request.producer_work_item_id.as_str(),
                    &encode(&receipt)?,
                )?;
                Ok(receipt)
            },
        )
    }

    /// Look up the durable ProducerRegistrationReceipt by ProducerWorkItemId
    /// after verifying the authenticated principal.
    pub fn producer_receipt(
        &self,
        work_item_id: &OpaqueId,
        authenticated_principal: &OpaqueId,
    ) -> Result<ProducerRegistrationReceipt, AdmissionError> {
        let row = self
            .inner
            .producer_work(work_item_id.as_str())?
            .ok_or(AdmissionError::NotFound)?;

        let existing_request: ProducerRegistrationRequest = decode(&row.request_json)?;

        if existing_request.producer_identity.as_str() != authenticated_principal.as_str() {
            return Err(AdmissionError::CrossPrincipalReplay);
        }

        decode(&row.receipt_json)
    }

    /// Read the request paired with a local producer receipt after verifying
    /// the authenticated principal. This proves only that a row exists in this
    /// local ledger; it is not external registry authorization and must not be
    /// represented as such.
    pub fn producer_request(
        &self,
        work_item_id: &OpaqueId,
        authenticated_principal: &OpaqueId,
    ) -> Result<ProducerRegistrationRequest, AdmissionError> {
        let row = self
            .inner
            .producer_work(work_item_id.as_str())?
            .ok_or(AdmissionError::NotFound)?;

        let existing_request: ProducerRegistrationRequest = decode(&row.request_json)?;

        if existing_request.producer_identity.as_str() != authenticated_principal.as_str() {
            return Err(AdmissionError::CrossPrincipalReplay);
        }

        Ok(existing_request)
    }

    /// Return persisted dependency requests and receipts for the exact artifact.
    /// A foreign producer work item is rejected rather than silently included.
    pub fn dependency_entries_for(
        &self,
        artifact_ref: &OpaqueId,
        artifact_version: &OpaqueId,
        work_item_id: &OpaqueId,
    ) -> Result<Vec<(DependencyRegistrationRequest, DependencyRegistrationReceipt)>, AdmissionError>
    {
        let rows = self
            .inner
            .dependency_edges_for_artifact(artifact_ref.as_str(), artifact_version.as_str())?;
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let request: DependencyRegistrationRequest = decode(&row.request_json)?;
            let receipt: DependencyRegistrationReceipt = decode(&row.receipt_json)?;
            if &request.producer_work_item_id != work_item_id {
                return Err(AdmissionError::ReceiptMismatch);
            }
            entries.push((request, receipt));
        }
        Ok(entries)
    }

    /// Count publication receipts for a focused compiler-wiring assertion.
    pub fn publication_receipt_count(&self) -> Result<u64, AdmissionError> {
        Ok(self.inner.publication_receipt_count()?)
    }

    /// Count producer ledger rows, exposing the idempotency invariant for §4.1 tests.
    pub fn producer_ledger_count(&self) -> Result<u64, AdmissionError> {
        Ok(self.inner.producer_ledger_count()?)
    }

    /// Register one artifact dependency edge idempotently; incomplete sets remain hidden (§4.2).
    pub fn register_dependency(
        &mut self,
        request: DependencyRegistrationRequest,
    ) -> Result<DependencyRegistrationReceipt, AdmissionError> {
        validate_dependency_request(&request)?;
        self.inner.with_immediate_tx(
            |tx| -> Result<DependencyRegistrationReceipt, AdmissionError> {
                if let Some(existing) =
                    tx.dependency_by_id(request.dependency_registration_id.as_str())?
                {
                    if existing.request_digest != request.request_digest {
                        return Err(AdmissionError::IdempotencyConflict);
                    }
                    let existing_request: DependencyRegistrationRequest =
                        decode(&existing.request_json)?;
                    if existing_request.producer_work_item_id != request.producer_work_item_id
                        || existing_request.artifact_ref != request.artifact_ref
                        || existing_request.artifact_version != request.artifact_version
                        || existing_request.source_ref != request.source_ref
                        || existing_request.scope_refs != request.scope_refs
                    {
                        return Err(AdmissionError::IdempotencyConflict);
                    }
                    return decode(&existing.receipt_json);
                }
                if !tx.producer_work_exists(request.producer_work_item_id.as_str())? {
                    return Err(AdmissionError::NotFound);
                }
                let receipt = DependencyRegistrationReceipt {
                    receipt_id: OpaqueId::new(format!(
                        "dependency-registration:{}",
                        request.dependency_registration_id.as_str()
                    ))
                    .map_err(|_| AdmissionError::InvalidInput("dependency receipt id"))?,
                    dependency_registration_id: request.dependency_registration_id.clone(),
                    artifact_ref: request.artifact_ref.clone(),
                    artifact_version: request.artifact_version.clone(),
                    request_digest: request.request_digest.clone(),
                };
                tx.insert_dependency(DependencyInsert {
                    dependency_id: request.dependency_registration_id.as_str(),
                    artifact_ref: request.artifact_ref.as_str(),
                    artifact_version: request.artifact_version.as_str(),
                    work_item_id: request.producer_work_item_id.as_str(),
                    request_digest: &request.request_digest,
                    request_json: &encode(&request)?,
                    receipt_json: &encode(&receipt)?,
                })?;
                Ok(receipt)
            },
        )
    }

    /// Return whether all declared dependency edges exist; never treats a partial set as visible (§4.2).
    pub fn dependencies_complete(
        &self,
        artifact_ref: &OpaqueId,
        artifact_version: &OpaqueId,
    ) -> Result<bool, AdmissionError> {
        let rows = self
            .inner
            .dependency_edges_for_artifact(artifact_ref.as_str(), artifact_version.as_str())?;
        dependencies_complete_from_rows(&rows)
    }

    /// Return whether all declared dependency edges belonging to `work_item_id`
    /// exist. Edges belonging to other work items never satisfy completeness for
    /// `work_item_id`.
    pub fn dependencies_complete_for_work_item(
        &self,
        artifact_ref: &OpaqueId,
        artifact_version: &OpaqueId,
        work_item_id: &OpaqueId,
    ) -> Result<bool, AdmissionError> {
        let rows = self
            .inner
            .dependency_edges_for_artifact(artifact_ref.as_str(), artifact_version.as_str())?;
        let mut matching = Vec::new();
        for row in &rows {
            let req: DependencyRegistrationRequest = decode(&row.request_json)?;
            if &req.producer_work_item_id == work_item_id {
                matching.push(row.clone());
            }
        }
        dependencies_complete_from_rows(&matching)
    }

    /// Read the current local fence generation and protocol sequence (§4.3).
    pub fn observe_fence(&self) -> Result<FenceInstallReceipt, AdmissionError> {
        let meta = self.inner.meta()?;
        Ok(FenceInstallReceipt {
            fence_generation: meta.fence_generation,
            protocol_sequence: meta.protocol_sequence,
        })
    }

    /// Install a fence only if the observed protocol sequence is current (§4.3).
    pub fn install_fence(
        &mut self,
        expected_protocol_sequence: u64,
    ) -> Result<FenceInstallReceipt, AdmissionError> {
        self.inner
            .with_immediate_tx(|tx| -> Result<FenceInstallReceipt, AdmissionError> {
                let current = tx.meta()?;
                if current.protocol_sequence != expected_protocol_sequence {
                    return Err(AdmissionError::StaleProtocol {
                        expected: expected_protocol_sequence,
                        actual: current.protocol_sequence,
                    });
                }
                let next = FenceInstallReceipt {
                    fence_generation: current.fence_generation + 1,
                    protocol_sequence: current.protocol_sequence + 1,
                };
                tx.update_meta(next.fence_generation, next.protocol_sequence)?;
                Ok(next)
            })
    }

    /// Execute the final gate in the same serialization domain as fence installation (§4.3).
    ///
    /// This local implementation atomically persists the publication decision and
    /// consumes the observed protocol sequence. It is not a D service API and does
    /// not establish a cross-service Storage visibility transaction.
    ///
    /// Validation order is deliberate: the fence generation is checked before the
    /// protocol sequence, so a concurrent fence installation always surfaces as
    /// `StaleFence` rather than `StaleProtocol`.
    pub fn final_publication_gate(
        &mut self,
        request: PublicationGateRequest,
    ) -> Result<PublicationReceipt, AdmissionError> {
        validate_publication_request(&request)?;
        self.inner
            .with_immediate_tx(|tx| -> Result<PublicationReceipt, AdmissionError> {
                if let Some(existing) =
                    tx.publication_by_id(request.publication_operation_id.as_str())?
                {
                    if existing.request_digest != request.request_digest {
                        return Err(AdmissionError::IdempotencyConflict);
                    }
                    let existing_receipt: PublicationReceipt = decode(&existing.receipt_json)?;
                    let mut provided_deps = request.dependency_receipt_ids.clone();
                    provided_deps.sort_by(|a, b| a.as_str().cmp(b.as_str()));
                    let mut existing_deps = existing_receipt.dependency_receipt_ids.clone();
                    existing_deps.sort_by(|a, b| a.as_str().cmp(b.as_str()));
                    if existing_receipt.producer_work_item_id != request.producer_work_item_id
                        || existing_receipt.artifact_ref != request.artifact_ref
                        || existing_receipt.artifact_version != request.artifact_version
                        || existing_receipt.permission_epoch != request.permission_epoch
                        || existing_deps != provided_deps
                    {
                        return Err(AdmissionError::IdempotencyConflict);
                    }
                    return Ok(existing_receipt);
                }
                let meta = tx.meta()?;
                if meta.fence_generation != request.observed_fence_generation {
                    return Err(AdmissionError::StaleFence {
                        expected: request.observed_fence_generation,
                        actual: meta.fence_generation,
                    });
                }
                if meta.protocol_sequence != request.observed_protocol_sequence {
                    return Err(AdmissionError::StaleProtocol {
                        expected: request.observed_protocol_sequence,
                        actual: meta.protocol_sequence,
                    });
                }
                if !tx.producer_work_exists(request.producer_work_item_id.as_str())? {
                    return Err(AdmissionError::NotFound);
                }
                let rows = tx.dependency_edges_for_artifact(
                    request.artifact_ref.as_str(),
                    request.artifact_version.as_str(),
                )?;
                let mut stored_ids = Vec::with_capacity(rows.len());
                for row in &rows {
                    let dep_request: DependencyRegistrationRequest = decode(&row.request_json)?;
                    if dep_request.producer_work_item_id != request.producer_work_item_id {
                        return Err(AdmissionError::ReceiptMismatch);
                    }
                    let receipt: DependencyRegistrationReceipt = decode(&row.receipt_json)?;
                    stored_ids.push(receipt.receipt_id);
                }
                let mut provided = request.dependency_receipt_ids.clone();
                stored_ids.sort_by(|a, b| a.as_str().cmp(b.as_str()));
                provided.sort_by(|a, b| a.as_str().cmp(b.as_str()));
                if stored_ids != provided {
                    return Err(AdmissionError::ReceiptMismatch);
                }
                if !dependencies_complete_from_rows(&rows)? {
                    return Err(AdmissionError::DependencySetIncomplete);
                }
                let next_sequence = meta.protocol_sequence + 1;
                let receipt = PublicationReceipt {
                    receipt_id: OpaqueId::new(format!(
                        "publication:{}",
                        request.publication_operation_id.as_str()
                    ))
                    .map_err(|_| AdmissionError::InvalidInput("publication receipt id"))?,
                    publication_operation_id: request.publication_operation_id.clone(),
                    artifact_ref: request.artifact_ref.clone(),
                    artifact_version: request.artifact_version.clone(),
                    producer_work_item_id: request.producer_work_item_id.clone(),
                    dependency_receipt_ids: provided,
                    fence_generation: meta.fence_generation,
                    permission_epoch: request.permission_epoch.clone(),
                    protocol_sequence: next_sequence,
                    visible: true,
                };
                tx.insert_publication(
                    request.publication_operation_id.as_str(),
                    request.artifact_ref.as_str(),
                    request.artifact_version.as_str(),
                    &request.request_digest,
                    &encode(&receipt)?,
                )?;
                tx.update_meta(meta.fence_generation, next_sequence)?;
                Ok(receipt)
            })
    }

    /// Report whether an artifact has a committed local publication receipt (§4.2–§4.3).
    pub fn is_artifact_visible(
        &self,
        artifact_ref: &OpaqueId,
        artifact_version: &OpaqueId,
    ) -> Result<bool, AdmissionError> {
        Ok(self
            .inner
            .is_artifact_visible(artifact_ref.as_str(), artifact_version.as_str())?)
    }

    /// Count dependency ledger rows for idempotency and partial-registration checks (§4.2).
    pub fn dependency_ledger_count(&self) -> Result<u64, AdmissionError> {
        Ok(self.inner.dependency_ledger_count()?)
    }

    /// Retrieve the committed PublicationReceipt by PublicationOperationId (§4.3).
    pub fn publication_receipt(
        &self,
        operation_id: &OpaqueId,
    ) -> Result<PublicationReceipt, AdmissionError> {
        let row = self
            .inner
            .publication_by_id(operation_id.as_str())?
            .ok_or(AdmissionError::NotFound)?;
        decode(&row.receipt_json)
    }

    /// Compute a stable SHA-256 digest for a serializable request payload (§4.1–§4.3).
    pub fn request_digest<T: Serialize>(request: &T) -> Result<String, AdmissionError> {
        let bytes = serde_json::to_vec(request)?;
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }

    /// Insert one immutable `canonical_commits` row and return the reference that
    /// names it (`D-OWNER-DECISION-CANONICAL-COMMIT-001` §3).
    pub fn issue_canonical_commit(
        &mut self,
        commit_id: &OpaqueId,
        issuer: &IssuerId,
        subject_digest: &OpaqueId,
        issued_at: &str,
    ) -> Result<CanonicalCommitRef, AdmissionError> {
        if issuer.as_str() != DEV_BASELINE_ISSUER {
            return Err(AdmissionError::InvalidInput(
                "issuer is not on the dev-baseline allowlist",
            ));
        }
        if !is_sha256_hex(subject_digest.as_str()) || !is_rfc3339_utc(issued_at) {
            return Err(AdmissionError::InvalidInput(
                "subject digest or issued_at is not in canonical form",
            ));
        }
        let data = CanonicalCommitData {
            commit_id: commit_id.clone(),
            issuer: issuer.clone(),
            subject_digest: subject_digest.clone(),
            issued_at: issued_at.to_owned(),
        };
        let reference = CanonicalCommitRef::from_issued_data(data)
            .map_err(|_| AdmissionError::InvalidInput("canonical commit fields"))?;
        self.inner
            .with_immediate_tx(|tx| -> Result<CanonicalCommitRef, AdmissionError> {
                if let Some(stored) = tx.canonical_commit(commit_id.as_str())? {
                    let identical = stored.issuer_id == issuer.as_str()
                        && stored.subject_digest == subject_digest.as_str()
                        && stored.issued_at == issued_at
                        && stored.signature.is_empty();
                    if !identical {
                        return Err(AdmissionError::IdempotencyConflict);
                    }
                    return Ok(reference);
                }
                tx.insert_canonical_commit(
                    commit_id.as_str(),
                    issuer.as_str(),
                    subject_digest.as_str(),
                    issued_at,
                    "",
                )?;
                Ok(reference)
            })
    }

    /// Record-backed, three-outcome canonical commit validation (§4).
    pub fn validate_canonical_commit(
        &self,
        cursor: &OpaqueId,
        reference: &CanonicalCommitRef,
        expected_subject_digest: &OpaqueId,
    ) -> Result<bool, CanonicalCommitValidationError> {
        let data = reference
            .data()
            .ok_or(CanonicalCommitValidationError::PendingReference)?;
        if cursor != &data.commit_id {
            return Err(CanonicalCommitValidationError::CursorMismatch);
        }
        let stored = canonical_commit_from_port(&self.inner, &data.commit_id)?;
        validate_canonical_commit_row(&stored, data, expected_subject_digest)
    }

    /// Insert one immutable authorization decision and return its
    /// content-bearing reference.
    pub fn issue_authorization_decision(
        &mut self,
        decision_id: &OpaqueId,
        issuer: &IssuerId,
        subject_digest: &OpaqueId,
        issued_at: &str,
        decision_kind: AuthorizationDecisionKind,
    ) -> Result<AuthorizationDecisionRef, AdmissionError> {
        if issuer.as_str() != I_DEV_BASELINE_ISSUER {
            return Err(AdmissionError::InvalidInput(
                "issuer is not on the I dev-baseline allowlist",
            ));
        }
        if !is_sha256_hex(subject_digest.as_str()) || !is_rfc3339_utc(issued_at) {
            return Err(AdmissionError::InvalidInput(
                "subject digest or issued_at is not in canonical form",
            ));
        }
        let data = AuthorizationDecisionData {
            decision_id: decision_id.clone(),
            issuer: issuer.clone(),
            subject_digest: subject_digest.clone(),
            issued_at: issued_at.to_owned(),
            decision_kind,
        };
        let reference = AuthorizationDecisionRef::from_issued_data(data)
            .map_err(|_| AdmissionError::InvalidInput("authorization decision fields"))?;
        let kind = authorization_decision_kind_str(decision_kind);
        self.inner
            .with_immediate_tx(|tx| -> Result<AuthorizationDecisionRef, AdmissionError> {
                if let Some(stored) = tx.authorization_decision(decision_id.as_str())? {
                    let identical = stored.issuer_id == issuer.as_str()
                        && stored.subject_digest == subject_digest.as_str()
                        && stored.issued_at == issued_at
                        && stored.decision_kind == kind
                        && stored.signature.is_empty();
                    if !identical {
                        return Err(AdmissionError::IdempotencyConflict);
                    }
                    return Ok(reference);
                }
                tx.insert_authorization_decision(
                    decision_id.as_str(),
                    issuer.as_str(),
                    subject_digest.as_str(),
                    issued_at,
                    kind,
                    "",
                )?;
                Ok(reference)
            })
    }

    /// Record-backed authorization decision validation.
    pub fn validate_authorization_decision(
        &self,
        reference: &AuthorizationDecisionRef,
        expected_subject_digest: &OpaqueId,
    ) -> Result<bool, AuthorizationDecisionValidationError> {
        let data = reference
            .data()
            .ok_or(AuthorizationDecisionValidationError::PendingReference)?;
        let stored = authorization_decision_from_port(&self.inner, &data.decision_id)?;
        let stored_kind = validate_stored_authorization_decision(&stored)?;
        if stored.issuer_id != data.issuer.as_str() {
            return Err(AuthorizationDecisionValidationError::RecordMismatch(
                "issuer",
            ));
        }
        if stored.subject_digest != data.subject_digest.as_str() {
            return Err(AuthorizationDecisionValidationError::RecordMismatch(
                "subject_digest",
            ));
        }
        if stored.issued_at != data.issued_at {
            return Err(AuthorizationDecisionValidationError::RecordMismatch(
                "issued_at",
            ));
        }
        if stored_kind != data.decision_kind {
            return Err(AuthorizationDecisionValidationError::RecordMismatch(
                "decision_kind",
            ));
        }
        Ok(stored.subject_digest == expected_subject_digest.as_str())
    }

    /// Read the recorded decision kind.
    pub fn authorization_decision_kind(
        &self,
        reference: &AuthorizationDecisionRef,
    ) -> Result<AuthorizationDecisionKind, AuthorizationDecisionValidationError> {
        let data = reference
            .data()
            .ok_or(AuthorizationDecisionValidationError::PendingReference)?;
        let stored = authorization_decision_from_port(&self.inner, &data.decision_id)?;
        let stored_kind = validate_stored_authorization_decision(&stored)?;
        if stored.issuer_id != data.issuer.as_str() {
            return Err(AuthorizationDecisionValidationError::RecordMismatch(
                "issuer",
            ));
        }
        if stored.subject_digest != data.subject_digest.as_str() {
            return Err(AuthorizationDecisionValidationError::RecordMismatch(
                "subject_digest",
            ));
        }
        if stored.issued_at != data.issued_at {
            return Err(AuthorizationDecisionValidationError::RecordMismatch(
                "issued_at",
            ));
        }
        if stored_kind != data.decision_kind {
            return Err(AuthorizationDecisionValidationError::RecordMismatch(
                "decision_kind",
            ));
        }
        Ok(stored_kind)
    }

    /// Insert one immutable attestation record and return its content-bearing
    /// reference.
    pub fn issue_attestation(
        &mut self,
        attestation_id: &OpaqueId,
        issuer: &IssuerId,
        subject_digest: &OpaqueId,
        issued_at: &str,
    ) -> Result<AttestorRef, AdmissionError> {
        if issuer.as_str() != I_DEV_BASELINE_ATTESTOR {
            return Err(AdmissionError::InvalidInput(
                "attestor issuer is not on the I dev-baseline allowlist",
            ));
        }
        if !is_sha256_hex(subject_digest.as_str()) || !is_rfc3339_utc(issued_at) {
            return Err(AdmissionError::InvalidInput(
                "attestor subject digest or issued_at is not in canonical form",
            ));
        }
        let reference = AttestorRef::from_issued_data(AttestorData {
            attestation_id: attestation_id.clone(),
            issuer: issuer.clone(),
            subject_digest: subject_digest.clone(),
            issued_at: issued_at.to_owned(),
        })
        .map_err(|_| AdmissionError::InvalidInput("attestor fields"))?;
        self.inner
            .with_immediate_tx(|tx| -> Result<AttestorRef, AdmissionError> {
                if let Some(stored) = tx.attestation(attestation_id.as_str())? {
                    let identical = stored.issuer_id == issuer.as_str()
                        && stored.subject_digest == subject_digest.as_str()
                        && stored.issued_at == issued_at
                        && stored.signature.is_empty();
                    if !identical {
                        return Err(AdmissionError::IdempotencyConflict);
                    }
                    return Ok(reference);
                }
                tx.insert_attestation(
                    attestation_id.as_str(),
                    issuer.as_str(),
                    subject_digest.as_str(),
                    issued_at,
                    "",
                )?;
                Ok(reference)
            })
    }

    /// Validate an issued attestor against its durable row and the expected
    /// subject digest.
    pub fn validate_attestor(
        &self,
        reference: &AttestorRef,
        expected_subject_digest: &OpaqueId,
    ) -> Result<(), AttestorValidationError> {
        let data = reference
            .data()
            .ok_or(AttestorValidationError::PendingReference)?;
        let stored = attestation_from_port(&self.inner, &data.attestation_id)?;
        if stored.issuer_id != I_DEV_BASELINE_ATTESTOR {
            return Err(AttestorValidationError::UnsupportedIssuer);
        }
        if !is_sha256_hex(&stored.subject_digest)
            || !is_rfc3339_utc(&stored.issued_at)
            || !stored.signature.is_empty()
        {
            return Err(AttestorValidationError::RecordMalformed);
        }
        if stored.issuer_id != data.issuer.as_str() {
            return Err(AttestorValidationError::RecordMismatch("issuer"));
        }
        if stored.subject_digest != data.subject_digest.as_str() {
            return Err(AttestorValidationError::RecordMismatch("subject_digest"));
        }
        if stored.issued_at != data.issued_at {
            return Err(AttestorValidationError::RecordMismatch("issued_at"));
        }
        if stored.subject_digest != expected_subject_digest.as_str() {
            return Err(AttestorValidationError::RecordMismatch(
                "expected_subject_digest",
            ));
        }
        Ok(())
    }
}
/// D barrier interpretation for each E lifecycle state, per §3.
pub fn barrier_meaning(state: WorkState) -> BarrierMeaning {
    use WorkState::*;

    match state {
        Received | Validating | Accepted => BarrierMeaning::NoAdmissionImplied,
        DRegistrationPending => BarrierMeaning::RegistrationOutcomeMustBeResolved,
        UnknownReconciliation => BarrierMeaning::OutcomeUnknownFailClosed,
        Registered | Queued => BarrierMeaning::DurableRegistrationOpen,
        Leased => BarrierMeaning::DurableRegistrationOpenLeaseTelemetry,
        Running | CandidatePrivate => BarrierMeaning::DurableRegistrationOpenExecutionTelemetry,
        StagedPrivate => BarrierMeaning::DurableRegistrationOpenPrivateStaging,
        DependencyRegistrationPending => BarrierMeaning::DependencyInventoryMustBeComplete,
        DependencyRegistered | PreparedHidden => BarrierMeaning::DependenciesDurableArtifactHidden,
        PublicationGatePending => BarrierMeaning::PublicationDecisionPendingArtifactHidden,
        Published => BarrierMeaning::PublicationReceiptDurable,
        RetryQueued | DlqParked => BarrierMeaning::NonTerminalReplayRemainsPossible,
        SuppressedQuarantined => BarrierMeaning::SuppressedNoPublicationEvidenceRequired,
        Rejected | Cancelled | Terminal => BarrierMeaning::TerminalEvidenceRequiresDValidation,
    }
}

/// Return the complete legal transition relation defined by §2.
pub fn legal_transition(from: WorkState, to: WorkState) -> bool {
    use WorkState::*;

    matches!(
        (from, to),
        (Received, Validating)
            | (Validating, Accepted)
            | (Validating, Rejected)
            | (Accepted, DRegistrationPending)
            | (Accepted, Cancelled)
            | (Accepted, SuppressedQuarantined)
            | (DRegistrationPending, Registered)
            | (DRegistrationPending, UnknownReconciliation)
            | (UnknownReconciliation, Registered)
            | (UnknownReconciliation, DRegistrationPending)
            // Publication operation reconciliation.
            // An ambiguous acknowledgement must not become success or abort.
            | (PublicationGatePending, UnknownReconciliation)
            | (UnknownReconciliation, PublicationGatePending)
            | (Registered, Queued)
            | (Queued, Leased)
            | (Leased, Running)
            | (Running, CandidatePrivate)
            | (Running, RetryQueued)
            | (Running, SuppressedQuarantined)
            | (CandidatePrivate, StagedPrivate)
            | (CandidatePrivate, RetryQueued)
            | (CandidatePrivate, SuppressedQuarantined)
            | (StagedPrivate, DependencyRegistrationPending)
            | (StagedPrivate, RetryQueued)
            | (StagedPrivate, SuppressedQuarantined)
            | (DependencyRegistrationPending, DependencyRegistered)
            | (DependencyRegistrationPending, RetryQueued)
            | (DependencyRegistrationPending, UnknownReconciliation)
            | (DependencyRegistered, PreparedHidden)
            | (PreparedHidden, PublicationGatePending)
            | (PublicationGatePending, Published)
            | (RetryQueued, Queued)
            | (RetryQueued, DlqParked)
            | (DlqParked, RetryQueued)
            | (SuppressedQuarantined, Terminal)
            | (Published, Terminal)
            | (Rejected, Terminal)
            | (Cancelled, Terminal)
            | (Leased, Cancelled)
            | (Leased, SuppressedQuarantined)
            | (Queued, Cancelled)
            | (Queued, SuppressedQuarantined)
            | (Running, Cancelled)
            | (StagedPrivate, Cancelled)
    )
}

fn dependencies_complete_from_rows(rows: &[DependencyEdgeRow]) -> Result<bool, AdmissionError> {
    let mut required: Option<u32> = None;
    let mut count = 0_u32;
    for row in rows {
        let request: DependencyRegistrationRequest = decode(&row.request_json)?;
        if let Some(expected) = required {
            if expected != request.required_dependency_count {
                return Err(AdmissionError::InvalidInput(
                    "inconsistent dependency count",
                ));
            }
        } else {
            required = Some(request.required_dependency_count);
        }
        count += 1;
    }
    Ok(required.map(|n| count >= n).unwrap_or(false))
}

fn canonical_commit_from_port<L: AdmissionLedgerPort>(
    port: &L,
    commit_id: &OpaqueId,
) -> Result<CanonicalCommitRow, CanonicalCommitValidationError> {
    port.canonical_commit(commit_id.as_str())
        .map_err(|_| CanonicalCommitValidationError::ReadFailed)?
        .ok_or(CanonicalCommitValidationError::RecordMissing)
}

/// Checks a stored canonical commit row for authority and shape, then compares
/// it to the reference it must back.
fn validate_canonical_commit_row(
    stored: &CanonicalCommitRow,
    data: &CanonicalCommitData,
    expected_subject_digest: &OpaqueId,
) -> Result<bool, CanonicalCommitValidationError> {
    if stored.issuer_id != DEV_BASELINE_ISSUER {
        return Err(CanonicalCommitValidationError::UnsupportedIssuer);
    }
    if !is_sha256_hex(&stored.subject_digest)
        || !is_rfc3339_utc(&stored.issued_at)
        || !stored.signature.is_empty()
    {
        return Err(CanonicalCommitValidationError::RecordMalformed);
    }
    if stored.subject_digest != data.subject_digest.as_str() {
        return Err(CanonicalCommitValidationError::RecordMismatch(
            "subject_digest",
        ));
    }
    if stored.issued_at != data.issued_at {
        return Err(CanonicalCommitValidationError::RecordMismatch("issued_at"));
    }
    Ok(stored.subject_digest == expected_subject_digest.as_str())
}

fn authorization_decision_from_port<L: AdmissionLedgerPort>(
    port: &L,
    decision_id: &OpaqueId,
) -> Result<AuthorizationDecisionRow, AuthorizationDecisionValidationError> {
    port.authorization_decision(decision_id.as_str())
        .map_err(|_| AuthorizationDecisionValidationError::ReadFailed)?
        .ok_or(AuthorizationDecisionValidationError::RecordMissing)
}

/// Checks a stored authorization decision row for authority and shape, then
/// decodes its kind.
///
/// Shared by the reference validator and the kind accessor so both reject the
/// same rows. Authority is checked before shape: an untrusted issuer is reported
/// as such even if its row is also malformed.
fn validate_stored_authorization_decision(
    stored: &AuthorizationDecisionRow,
) -> Result<AuthorizationDecisionKind, AuthorizationDecisionValidationError> {
    if stored.issuer_id != I_DEV_BASELINE_ISSUER {
        return Err(AuthorizationDecisionValidationError::UnsupportedIssuer);
    }
    if !is_sha256_hex(&stored.subject_digest)
        || !is_rfc3339_utc(&stored.issued_at)
        || !stored.signature.is_empty()
        || !matches!(
            stored.decision_kind.as_str(),
            "Approved" | "Denied" | "Conditional"
        )
    {
        return Err(AuthorizationDecisionValidationError::RecordMalformed);
    }
    parse_authorization_decision_kind(&stored.decision_kind)
        .ok_or(AuthorizationDecisionValidationError::RecordMalformed)
}

fn attestation_from_port<L: AdmissionLedgerPort>(
    port: &L,
    attestation_id: &OpaqueId,
) -> Result<AttestationRow, AttestorValidationError> {
    port.attestation(attestation_id.as_str())
        .map_err(|_| AttestorValidationError::ReadFailed)?
        .ok_or(AttestorValidationError::RecordMissing)
}

fn authorization_decision_kind_str(kind: AuthorizationDecisionKind) -> &'static str {
    match kind {
        AuthorizationDecisionKind::Approved => "Approved",
        AuthorizationDecisionKind::Denied => "Denied",
        AuthorizationDecisionKind::Conditional => "Conditional",
    }
}

fn parse_authorization_decision_kind(value: &str) -> Option<AuthorizationDecisionKind> {
    match value {
        "Approved" => Some(AuthorizationDecisionKind::Approved),
        "Denied" => Some(AuthorizationDecisionKind::Denied),
        "Conditional" => Some(AuthorizationDecisionKind::Conditional),
        _ => None,
    }
}
fn encode<T: Serialize>(value: &T) -> Result<String, AdmissionError> {
    Ok(serde_json::to_string(value)?)
}

/// §6 migration: a persisted request written before the reference existed
/// decodes as the legacy pending marker, which never validates.
fn pending_canonical_commit_ref() -> CanonicalCommitRef {
    CanonicalCommitRef::pending_d()
}
fn decode<T: DeserializeOwned>(value: &str) -> Result<T, AdmissionError> {
    Ok(serde_json::from_str(value)?)
}

fn validate_producer_request(r: &ProducerRegistrationRequest) -> Result<(), AdmissionError> {
    if r.producer_class.trim().is_empty()
        || r.producer_identity.as_str().trim().is_empty()
        || r.source_refs.is_empty()
        || r.source_lineage_digest.trim().is_empty()
        || r.scope_refs.is_empty()
        || r.scope_refs.iter().any(|s| s.validate().is_err())
        || r.request_digest.trim().is_empty()
        || r.producer_schema_version.trim().is_empty()
    {
        return Err(AdmissionError::InvalidInput(
            "producer registration required fields",
        ));
    }
    Ok(())
}
fn validate_dependency_request(r: &DependencyRegistrationRequest) -> Result<(), AdmissionError> {
    if r.lineage_digest.trim().is_empty()
        || r.request_digest.trim().is_empty()
        || r.required_dependency_count == 0
        || r.scope_refs.is_empty()
        || r.scope_refs.iter().any(|s| s.validate().is_err())
    {
        return Err(AdmissionError::InvalidInput(
            "dependency registration required fields",
        ));
    }
    Ok(())
}
fn validate_publication_request(r: &PublicationGateRequest) -> Result<(), AdmissionError> {
    if r.dependency_receipt_ids.is_empty()
        || r.request_digest.trim().is_empty()
        || r.scope_refs.is_empty()
        || r.scope_refs.iter().any(|s| s.validate().is_err())
    {
        return Err(AdmissionError::InvalidInput(
            "publication gate required fields",
        ));
    }
    Ok(())
}

/// Current UTC wall-clock timestamp helper retained for future durable evidence (§4.1–§4.3).
pub fn timestamp_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

/// The dev-baseline issuer's clock, formatted as RFC 3339 UTC.
///
/// Validation checks syntax and equality only; it never decides freshness, so a
/// small civil-date conversion is enough and no time-zone database is involved.
pub fn rfc3339_utc_now() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (seconds / 86_400) as i64;
    let of_day = seconds % 86_400;
    // Howard Hinnant's civil_from_days: shift the epoch to 0000-03-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        of_day / 3600,
        (of_day % 3600) / 60,
        of_day % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_domain::ScopeKind;
    use memory_event_store::testing::InMemoryAdmissionLedger;

    fn ledger() -> AdmissionLedger<InMemoryAdmissionLedger> {
        AdmissionLedger::new(InMemoryAdmissionLedger::new())
    }

    /// Read-side record override used to reproduce corrupt durable rows without
    /// naming storage internals.
    #[derive(Default)]
    struct ReadOverride {
        canonical: Option<CanonicalCommitRow>,
        authorization: Option<AuthorizationDecisionRow>,
        attestation: Option<AttestationRow>,
        unavailable: bool,
    }

    struct TestPort {
        inner: InMemoryAdmissionLedger,
        overrides: ReadOverride,
    }

    struct OverrideTx<'a> {
        inner: &'a mut dyn memory_event_store::admission::AdmissionTx,
        overrides: &'a ReadOverride,
    }

    impl memory_event_store::admission::AdmissionTx for OverrideTx<'_> {
        fn producer_work(
            &self,
            work_item_id: &str,
        ) -> Result<Option<memory_event_store::admission::ProducerWorkRow>, AdmissionPortError>
        {
            self.inner.producer_work(work_item_id)
        }

        fn update_producer_work_state(
            &mut self,
            work_item_id: &str,
            state_json: &str,
        ) -> Result<(), AdmissionPortError> {
            self.inner
                .update_producer_work_state(work_item_id, state_json)
        }

        fn insert_producer_work(
            &mut self,
            work_item_id: &str,
            request_digest: &str,
            request_json: &str,
            state_json: &str,
        ) -> Result<u64, AdmissionPortError> {
            self.inner
                .insert_producer_work(work_item_id, request_digest, request_json, state_json)
        }

        fn update_producer_work_receipt(
            &mut self,
            work_item_id: &str,
            receipt_json: &str,
        ) -> Result<(), AdmissionPortError> {
            self.inner
                .update_producer_work_receipt(work_item_id, receipt_json)
        }

        fn producer_work_exists(&self, work_item_id: &str) -> Result<bool, AdmissionPortError> {
            self.inner.producer_work_exists(work_item_id)
        }

        fn is_producer_registered(&self, producer_id: &str) -> Result<bool, AdmissionPortError> {
            self.inner.is_producer_registered(producer_id)
        }

        fn dependency_by_id(
            &self,
            dependency_id: &str,
        ) -> Result<Option<DependencyEdgeRow>, AdmissionPortError> {
            self.inner.dependency_by_id(dependency_id)
        }

        fn dependency_edges_for_artifact(
            &self,
            artifact_ref: &str,
            artifact_version: &str,
        ) -> Result<Vec<DependencyEdgeRow>, AdmissionPortError> {
            self.inner
                .dependency_edges_for_artifact(artifact_ref, artifact_version)
        }

        fn insert_dependency(
            &mut self,
            row: DependencyInsert<'_>,
        ) -> Result<(), AdmissionPortError> {
            self.inner.insert_dependency(row)
        }

        fn meta(&self) -> Result<memory_event_store::admission::MetaRow, AdmissionPortError> {
            self.inner.meta()
        }

        fn update_meta(
            &mut self,
            fence_generation: u64,
            protocol_sequence: u64,
        ) -> Result<(), AdmissionPortError> {
            self.inner.update_meta(fence_generation, protocol_sequence)
        }

        fn publication_by_id(
            &self,
            publication_id: &str,
        ) -> Result<Option<memory_event_store::admission::PublicationRow>, AdmissionPortError>
        {
            self.inner.publication_by_id(publication_id)
        }

        fn insert_publication(
            &mut self,
            publication_id: &str,
            artifact_ref: &str,
            artifact_version: &str,
            request_digest: &str,
            receipt_json: &str,
        ) -> Result<(), AdmissionPortError> {
            self.inner.insert_publication(
                publication_id,
                artifact_ref,
                artifact_version,
                request_digest,
                receipt_json,
            )
        }

        fn canonical_commit(
            &self,
            commit_id: &str,
        ) -> Result<Option<CanonicalCommitRow>, AdmissionPortError> {
            if let Some(row) = &self.overrides.canonical {
                return Ok(Some(row.clone()));
            }
            self.inner.canonical_commit(commit_id)
        }

        fn insert_canonical_commit(
            &mut self,
            commit_id: &str,
            issuer_id: &str,
            subject_digest: &str,
            issued_at: &str,
            signature: &str,
        ) -> Result<(), AdmissionPortError> {
            self.inner.insert_canonical_commit(
                commit_id,
                issuer_id,
                subject_digest,
                issued_at,
                signature,
            )
        }

        fn authorization_decision(
            &self,
            decision_id: &str,
        ) -> Result<Option<AuthorizationDecisionRow>, AdmissionPortError> {
            if let Some(row) = &self.overrides.authorization {
                return Ok(Some(row.clone()));
            }
            self.inner.authorization_decision(decision_id)
        }

        fn insert_authorization_decision(
            &mut self,
            decision_id: &str,
            issuer_id: &str,
            subject_digest: &str,
            issued_at: &str,
            decision_kind: &str,
            signature: &str,
        ) -> Result<(), AdmissionPortError> {
            self.inner.insert_authorization_decision(
                decision_id,
                issuer_id,
                subject_digest,
                issued_at,
                decision_kind,
                signature,
            )
        }

        fn attestation(
            &self,
            attestation_id: &str,
        ) -> Result<Option<AttestationRow>, AdmissionPortError> {
            if let Some(row) = &self.overrides.attestation {
                return Ok(Some(row.clone()));
            }
            self.inner.attestation(attestation_id)
        }

        fn insert_attestation(
            &mut self,
            attestation_id: &str,
            issuer_id: &str,
            subject_digest: &str,
            issued_at: &str,
            signature: &str,
        ) -> Result<(), AdmissionPortError> {
            self.inner.insert_attestation(
                attestation_id,
                issuer_id,
                subject_digest,
                issued_at,
                signature,
            )
        }
    }

    fn with_override(
        ledger: AdmissionLedger<InMemoryAdmissionLedger>,
        overrides: ReadOverride,
    ) -> AdmissionLedger<TestPort> {
        AdmissionLedger::new(TestPort {
            inner: ledger.into_inner(),
            overrides,
        })
    }

    fn canonical_row(reference: &CanonicalCommitRef) -> CanonicalCommitRow {
        let data = reference.data().unwrap();
        CanonicalCommitRow {
            issuer_id: data.issuer.as_str().to_owned(),
            subject_digest: data.subject_digest.as_str().to_owned(),
            issued_at: data.issued_at.clone(),
            signature: String::new(),
        }
    }

    fn corrupt_canonical(
        ledger: AdmissionLedger<InMemoryAdmissionLedger>,
        reference: &CanonicalCommitRef,
        mutate: impl FnOnce(&mut CanonicalCommitRow),
    ) -> AdmissionLedger<TestPort> {
        let mut row = canonical_row(reference);
        mutate(&mut row);
        with_override(
            ledger,
            ReadOverride {
                canonical: Some(row),
                ..ReadOverride::default()
            },
        )
    }

    fn authorization_row(reference: &AuthorizationDecisionRef) -> AuthorizationDecisionRow {
        let data = reference.data().unwrap();
        AuthorizationDecisionRow {
            issuer_id: data.issuer.as_str().to_owned(),
            subject_digest: data.subject_digest.as_str().to_owned(),
            issued_at: data.issued_at.clone(),
            decision_kind: authorization_decision_kind_str(data.decision_kind).to_owned(),
            signature: String::new(),
        }
    }

    fn corrupt_authorization(
        ledger: AdmissionLedger<InMemoryAdmissionLedger>,
        reference: &AuthorizationDecisionRef,
        mutate: impl FnOnce(&mut AuthorizationDecisionRow),
    ) -> AdmissionLedger<TestPort> {
        let mut row = authorization_row(reference);
        mutate(&mut row);
        with_override(
            ledger,
            ReadOverride {
                authorization: Some(row),
                ..ReadOverride::default()
            },
        )
    }

    fn attestation_row(reference: &AttestorRef) -> AttestationRow {
        let data = reference.data().unwrap();
        AttestationRow {
            issuer_id: data.issuer.as_str().to_owned(),
            subject_digest: data.subject_digest.as_str().to_owned(),
            issued_at: data.issued_at.clone(),
            signature: String::new(),
        }
    }

    fn corrupt_attestation(
        ledger: AdmissionLedger<InMemoryAdmissionLedger>,
        reference: &AttestorRef,
        mutate: impl FnOnce(&mut AttestationRow),
    ) -> AdmissionLedger<TestPort> {
        let mut row = attestation_row(reference);
        mutate(&mut row);
        with_override(
            ledger,
            ReadOverride {
                attestation: Some(row),
                ..ReadOverride::default()
            },
        )
    }

    impl memory_event_store::admission::AdmissionLedgerPort for TestPort {
        fn initialize(&mut self) -> Result<(), AdmissionPortError> {
            self.inner.initialize()
        }

        fn insert_producer(
            &mut self,
            producer_id: &str,
            registered_at: &str,
            registry_digest: &str,
        ) -> Result<(), AdmissionPortError> {
            self.inner
                .insert_producer(producer_id, registered_at, registry_digest)
        }

        fn is_producer_registered(&self, producer_id: &str) -> Result<bool, AdmissionPortError> {
            self.inner.is_producer_registered(producer_id)
        }

        fn producer_work(
            &self,
            work_item_id: &str,
        ) -> Result<Option<memory_event_store::admission::ProducerWorkRow>, AdmissionPortError>
        {
            self.inner.producer_work(work_item_id)
        }

        fn producer_work_exists(&self, work_item_id: &str) -> Result<bool, AdmissionPortError> {
            self.inner.producer_work_exists(work_item_id)
        }

        fn dependency_edges_for_artifact(
            &self,
            artifact_ref: &str,
            artifact_version: &str,
        ) -> Result<Vec<DependencyEdgeRow>, AdmissionPortError> {
            self.inner
                .dependency_edges_for_artifact(artifact_ref, artifact_version)
        }

        fn producer_ledger_count(&self) -> Result<u64, AdmissionPortError> {
            self.inner.producer_ledger_count()
        }

        fn dependency_ledger_count(&self) -> Result<u64, AdmissionPortError> {
            self.inner.dependency_ledger_count()
        }

        fn publication_receipt_count(&self) -> Result<u64, AdmissionPortError> {
            self.inner.publication_receipt_count()
        }

        fn is_artifact_visible(
            &self,
            artifact_ref: &str,
            artifact_version: &str,
        ) -> Result<bool, AdmissionPortError> {
            self.inner
                .is_artifact_visible(artifact_ref, artifact_version)
        }

        fn publication_by_id(
            &self,
            publication_id: &str,
        ) -> Result<Option<memory_event_store::admission::PublicationRow>, AdmissionPortError>
        {
            self.inner.publication_by_id(publication_id)
        }

        fn meta(&self) -> Result<memory_event_store::admission::MetaRow, AdmissionPortError> {
            self.inner.meta()
        }

        fn canonical_commit(
            &self,
            commit_id: &str,
        ) -> Result<Option<CanonicalCommitRow>, AdmissionPortError> {
            if self.overrides.unavailable {
                return Err(AdmissionPortError::StorageUnavailable);
            }
            if let Some(row) = &self.overrides.canonical {
                return Ok(Some(row.clone()));
            }
            self.inner.canonical_commit(commit_id)
        }

        fn authorization_decision(
            &self,
            decision_id: &str,
        ) -> Result<Option<AuthorizationDecisionRow>, AdmissionPortError> {
            if self.overrides.unavailable {
                return Err(AdmissionPortError::StorageUnavailable);
            }
            if let Some(row) = &self.overrides.authorization {
                return Ok(Some(row.clone()));
            }
            self.inner.authorization_decision(decision_id)
        }

        fn attestation(
            &self,
            attestation_id: &str,
        ) -> Result<Option<AttestationRow>, AdmissionPortError> {
            if self.overrides.unavailable {
                return Err(AdmissionPortError::StorageUnavailable);
            }
            if let Some(row) = &self.overrides.attestation {
                return Ok(Some(row.clone()));
            }
            self.inner.attestation(attestation_id)
        }

        fn with_immediate_tx<T, E, F>(&mut self, body: F) -> Result<T, E>
        where
            F: FnOnce(&mut dyn memory_event_store::admission::AdmissionTx) -> Result<T, E>,
            E: From<AdmissionPortError>,
        {
            let overrides = &self.overrides;
            self.inner.with_immediate_tx(|tx| {
                let mut tx = OverrideTx {
                    inner: tx,
                    overrides,
                };
                body(&mut tx)
            })
        }
    }

    fn id(s: &str) -> OpaqueId {
        OpaqueId::new(s).unwrap()
    }
    fn scope() -> ScopeRef {
        ScopeRef {
            scope_id: id("scope-1"),
            scope_kind: ScopeKind::User,
            namespace_key: "user:scope-1".into(),
        }
    }
    fn register_work(
        db: &mut AdmissionLedger<InMemoryAdmissionLedger>,
        request: ProducerRegistrationRequest,
    ) -> Result<ProducerRegistrationReceipt, AdmissionError> {
        let producer_id = request.producer_identity.clone();
        if !db.is_producer_registered(&producer_id)? {
            db.register_producer(&producer_id, "test-registry-digest")?;
        }
        db.register_producer_work(request)
    }

    fn producer() -> ProducerRegistrationRequest {
        ProducerRegistrationRequest {
            producer_work_item_id: id("work-1"),
            producer_class: "compiler".into(),
            producer_identity: id("producer-identity"),
            source_refs: vec![id("event-1")],
            source_lineage_digest: "lineage-1".into(),
            scope_refs: vec![scope()],
            operation_id: id("operation-1"),
            correlation_id: id("correlation-1"),
            causation_id: Some(id("cause-1")),
            admission_canonical_commit_cursor: None,
            canonical_commit_ref: CanonicalCommitRef::pending_d(),
            observed_fence_cursor: id("fence-observation-0"),
            permission_epoch: id("permission-epoch-1"),
            request_digest: "request-digest-1".into(),
            producer_schema_version: "v1".into(),
        }
    }
    fn dependency(edge: &str, source: &str) -> DependencyRegistrationRequest {
        DependencyRegistrationRequest {
            dependency_registration_id: id(edge),
            artifact_ref: id("artifact-1"),
            artifact_version: id("artifact-version-1"),
            producer_work_item_id: id("work-1"),
            derivation_run_id: id("run-1"),
            source_ref: id(source),
            source_version: None,
            provenance_ref: id("provenance-1"),
            scope_refs: vec![scope()],
            lineage_digest: "lineage-1".into(),
            required_dependency_count: 2,
            request_digest: format!("digest-{edge}"),
        }
    }
    fn gate(observation: FenceInstallReceipt, receipts: Vec<OpaqueId>) -> PublicationGateRequest {
        PublicationGateRequest {
            publication_operation_id: id("publication-op-1"),
            artifact_ref: id("artifact-1"),
            artifact_version: id("artifact-version-1"),
            producer_work_item_id: id("work-1"),
            derivation_run_id: id("run-1"),
            attempt_id: id("attempt-1"),
            lease_id: id("lease-1"),
            dependency_receipt_ids: receipts,
            permission_epoch: id("permission-epoch-2"),
            observed_fence_generation: observation.fence_generation,
            observed_protocol_sequence: observation.protocol_sequence,
            scope_refs: vec![scope()],
            request_digest: "publication-digest-1".into(),
        }
    }

    #[test]
    fn producer_work_rejects_unregistered_producer_as_configuration_error() {
        let mut db = ledger();
        let request = producer();
        let producer_id = request.producer_identity.clone();
        assert!(matches!(
            db.register_producer_work(request),
            Err(AdmissionError::ProducerNotRegistered { producer_id: found })
                if found == producer_id.as_str()
        ));
        assert_eq!(db.producer_ledger_count().unwrap(), 0);
    }

    #[test]
    fn producer_registry_rejects_duplicate_registration() {
        let mut db = ledger();
        let producer_id = id("producer-identity");
        db.register_producer(&producer_id, "registry-digest-1")
            .unwrap();
        assert!(matches!(
            db.register_producer(&producer_id, "registry-digest-1"),
            Err(AdmissionError::ProducerAlreadyRegistered)
        ));
    }

    #[test]
    fn one_registered_producer_can_admit_multiple_distinct_work_items() {
        let mut db = ledger();
        let producer_id = id("producer-identity");
        db.register_producer(&producer_id, "registry-digest-1")
            .unwrap();

        let first = db.register_producer_work(producer()).unwrap();
        let mut second_request = producer();
        second_request.producer_work_item_id = id("work-2");
        second_request.request_digest = "request-digest-2".into();
        let second = db.register_producer_work(second_request).unwrap();

        assert_ne!(first.producer_work_item_id, second.producer_work_item_id);
        assert_eq!(db.producer_ledger_count().unwrap(), 2);
    }

    #[test]
    fn producer_registration_is_idempotent_and_conflicting_digest_does_not_add_rows() {
        let mut db = ledger();
        let first = register_work(&mut db, producer()).unwrap();
        let retry = register_work(&mut db, producer()).unwrap();
        assert_eq!(first.receipt_id, retry.receipt_id);
        assert_eq!(db.producer_ledger_count().unwrap(), 1);
        let mut conflict = producer();
        conflict.request_digest = "different-digest".into();
        assert!(matches!(
            register_work(&mut db, conflict),
            Err(AdmissionError::IdempotencyConflict)
        ));
        assert_eq!(db.producer_ledger_count().unwrap(), 1);
    }

    #[test]
    fn cross_principal_replay_of_producer_work_is_rejected() {
        let mut db = ledger();

        let producer_a = id("producer-a");
        let producer_b = id("producer-b");

        db.register_producer(&producer_a, "registry-a").unwrap();
        db.register_producer(&producer_b, "registry-b").unwrap();

        let mut request_a = producer();
        request_a.producer_identity = producer_a.clone();
        request_a.producer_work_item_id = id("work-1");
        request_a.request_digest = "digest-D".into();

        let receipt_a = db.register_producer_work(request_a).unwrap();

        let mut request_b = producer();
        request_b.producer_identity = producer_b;
        request_b.producer_work_item_id = id("work-1");
        request_b.request_digest = "digest-D".into();

        let result = db.register_producer_work(request_b);

        assert!(
            matches!(&result, Err(AdmissionError::CrossPrincipalReplay)),
            "cross-principal replay must be rejected"
        );

        let err = result.unwrap_err();

        assert!(
            format!("{err}").contains("cross-principal"),
            "error must explicitly identify cross-principal replay"
        );

        assert_eq!(
            db.producer_receipt(&id("work-1"), &producer_a).unwrap(),
            receipt_a
        );

        assert_eq!(db.producer_ledger_count().unwrap(), 1);
    }

    #[test]
    fn same_principal_idempotent_replay_still_returns_receipt() {
        let mut db = ledger();

        let producer_a = id("producer-a");
        db.register_producer(&producer_a, "registry-a").unwrap();

        let mut request = producer();
        request.producer_identity = producer_a;
        request.producer_work_item_id = id("work-1");
        request.request_digest = "digest-D".into();

        let first = db.register_producer_work(request.clone()).unwrap();

        let retry = db.register_producer_work(request).unwrap();

        assert_eq!(first, retry);

        assert_eq!(
            db.producer_receipt(&id("work-1"), &id("producer-a"))
                .unwrap(),
            first
        );

        assert_eq!(db.producer_ledger_count().unwrap(), 1);
    }

    #[test]
    fn producer_receipt_lookup_and_not_found_are_distinct() {
        let mut db = ledger();
        let request = producer();
        let principal = request.producer_identity.clone();
        let receipt = register_work(&mut db, request).unwrap();

        assert_eq!(
            db.producer_receipt(&id("work-1"), &principal).unwrap(),
            receipt
        );

        assert!(matches!(
            db.producer_receipt(&id("missing"), &principal),
            Err(AdmissionError::NotFound)
        ));
    }

    #[test]
    fn producer_receipt_and_request_are_bound_to_authenticated_principal() {
        let mut db = ledger();

        let principal_a = id("producer-a");
        let principal_b = id("producer-b");

        db.register_producer(&principal_a, "registry-a").unwrap();
        db.register_producer(&principal_b, "registry-b").unwrap();

        let mut request = producer();
        request.producer_identity = principal_a.clone();
        request.producer_work_item_id = id("work-1");

        let expected_request = request.clone();

        let expected_receipt = db.register_producer_work(request).unwrap();

        // Positive control: principal A can read both records.
        assert_eq!(
            db.producer_receipt(&id("work-1"), &principal_a).unwrap(),
            expected_receipt
        );

        assert_eq!(
            db.producer_request(&id("work-1"), &principal_a).unwrap(),
            expected_request
        );

        // Negative controls: principal B must be rejected with the exact
        // security error for both independently exposed read paths.
        assert!(matches!(
            db.producer_receipt(&id("work-1"), &principal_b),
            Err(AdmissionError::CrossPrincipalReplay)
        ));

        assert!(matches!(
            db.producer_request(&id("work-1"), &principal_b),
            Err(AdmissionError::CrossPrincipalReplay)
        ));

        // Missing records remain distinguishable from cross-principal access.
        assert!(matches!(
            db.producer_receipt(&id("missing"), &principal_a),
            Err(AdmissionError::NotFound)
        ));

        assert!(matches!(
            db.producer_request(&id("missing"), &principal_a),
            Err(AdmissionError::NotFound)
        ));
    }

    #[test]
    fn partial_dependencies_remain_hidden_until_all_edges_are_registered() {
        let mut db = ledger();
        register_work(&mut db, producer()).unwrap();
        let first = db
            .register_dependency(dependency("dep-1", "source-1"))
            .unwrap();
        let replay = db
            .register_dependency(dependency("dep-1", "source-1"))
            .unwrap();
        assert_eq!(first.receipt_id, replay.receipt_id);
        assert_eq!(db.dependency_ledger_count().unwrap(), 1);
        let mut conflict = dependency("dep-1", "source-1");
        conflict.request_digest = "changed-digest".into();
        assert!(matches!(
            db.register_dependency(conflict),
            Err(AdmissionError::IdempotencyConflict)
        ));
        assert_eq!(db.dependency_ledger_count().unwrap(), 1);
        assert!(!db
            .is_artifact_visible(&id("artifact-1"), &id("artifact-version-1"))
            .unwrap());
        assert!(!db
            .dependencies_complete(&id("artifact-1"), &id("artifact-version-1"))
            .unwrap());
        let obs = db.observe_fence().unwrap();
        assert!(matches!(
            db.final_publication_gate(gate(obs, vec![first.receipt_id.clone()])),
            Err(AdmissionError::DependencySetIncomplete)
        ));
        let second = db
            .register_dependency(dependency("dep-2", "source-2"))
            .unwrap();
        assert!(db
            .dependencies_complete(&id("artifact-1"), &id("artifact-version-1"))
            .unwrap());
        assert!(!db
            .is_artifact_visible(&id("artifact-1"), &id("artifact-version-1"))
            .unwrap());
        assert!(db
            .final_publication_gate(gate(obs, vec![first.receipt_id, second.receipt_id]))
            .is_ok());
        assert!(db
            .is_artifact_visible(&id("artifact-1"), &id("artifact-version-1"))
            .unwrap());
    }

    #[test]
    fn final_gate_receipt_binds_observed_fence_and_permission_epoch() {
        let mut db = ledger();
        register_work(&mut db, producer()).unwrap();
        let first = db
            .register_dependency(dependency("dep-1", "source-1"))
            .unwrap();
        let second = db
            .register_dependency(dependency("dep-2", "source-2"))
            .unwrap();
        let observed = db.observe_fence().unwrap();
        let request = gate(observed, vec![first.receipt_id, second.receipt_id]);
        let receipt = db.final_publication_gate(request.clone()).unwrap();
        assert_eq!(db.final_publication_gate(request).unwrap(), receipt);
        assert!(db
            .is_artifact_visible(&id("artifact-1"), &id("artifact-version-1"))
            .unwrap());
        assert_eq!(receipt.fence_generation, observed.fence_generation);
        assert_eq!(receipt.permission_epoch, id("permission-epoch-2"));
        assert!(receipt.visible);
    }

    #[test]
    fn illegal_transition_accept_to_published_is_rejected() {
        assert!(!legal_transition(WorkState::Accepted, WorkState::Published));
        let mut db = ledger();
        register_work(&mut db, producer()).unwrap();
        assert!(matches!(
            db.transition_work_state(&id("work-1"), WorkState::Published),
            Err(AdmissionError::InvalidTransition {
                from: WorkState::Accepted,
                to: WorkState::Published
            })
        ));
    }

    #[test]
    fn alternative_exit_transitions_are_accepted_and_persisted() {
        // Each case starts from a fresh registered work item, follows the legal
        // path to the source state, then verifies both acceptance and durable state.
        let cases: [(&[WorkState], WorkState, WorkState); 5] = [
            (&[], WorkState::Accepted, WorkState::Cancelled),
            (&[], WorkState::Accepted, WorkState::SuppressedQuarantined),
            (
                &[
                    WorkState::DRegistrationPending,
                    WorkState::Registered,
                    WorkState::Queued,
                ],
                WorkState::Queued,
                WorkState::SuppressedQuarantined,
            ),
            (
                &[
                    WorkState::DRegistrationPending,
                    WorkState::Registered,
                    WorkState::Queued,
                    WorkState::Leased,
                ],
                WorkState::Leased,
                WorkState::SuppressedQuarantined,
            ),
            (
                &[
                    WorkState::DRegistrationPending,
                    WorkState::Registered,
                    WorkState::Queued,
                    WorkState::Leased,
                    WorkState::Running,
                    WorkState::CandidatePrivate,
                    WorkState::StagedPrivate,
                    WorkState::DependencyRegistrationPending,
                ],
                WorkState::DependencyRegistrationPending,
                WorkState::RetryQueued,
            ),
        ];

        for (index, (path, expected_from, target)) in cases.into_iter().enumerate() {
            let mut db = ledger();
            let mut request = producer();
            request.producer_work_item_id = id(&format!("work-alt-exit-{index}"));
            request.request_digest = format!("request-alt-exit-{index}");
            register_work(&mut db, request).unwrap();

            for state in path {
                db.transition_work_state(&id(&format!("work-alt-exit-{index}")), *state)
                    .unwrap();
            }
            let work_item_id = id(&format!("work-alt-exit-{index}"));
            let before_json = db
                .port()
                .producer_work(work_item_id.as_str())
                .unwrap()
                .unwrap()
                .state_json;
            assert_eq!(decode::<WorkState>(&before_json).unwrap(), expected_from);

            db.transition_work_state(&work_item_id, target).unwrap();

            let after_json = db
                .port()
                .producer_work(work_item_id.as_str())
                .unwrap()
                .unwrap()
                .state_json;
            assert_eq!(decode::<WorkState>(&after_json).unwrap(), target);
        }
    }

    #[test]
    fn gate_reports_stale_protocol_when_fence_generation_matches() {
        let mut db = ledger();
        register_work(&mut db, producer()).unwrap();
        let first = db
            .register_dependency(dependency("dep-1", "source-1"))
            .unwrap();
        let second = db
            .register_dependency(dependency("dep-2", "source-2"))
            .unwrap();

        let observed = db.observe_fence().unwrap();
        let installed = db.install_fence(observed.protocol_sequence).unwrap();
        assert_eq!(installed.fence_generation, observed.fence_generation + 1);
        assert_eq!(installed.protocol_sequence, observed.protocol_sequence + 1);

        let mut request = gate(observed, vec![first.receipt_id, second.receipt_id]);
        request.observed_fence_generation = installed.fence_generation;
        // Keep the old protocol sequence while observing the new fence generation:
        // fence validation passes, then protocol-sequence validation must fail.
        assert!(matches!(
            db.final_publication_gate(request),
            Err(AdmissionError::StaleProtocol {
                expected,
                actual
            }) if expected == observed.protocol_sequence
                && actual == installed.protocol_sequence
        ));
    }

    // ---- canonical commit record and validator (§3, §4, §8 criterion 7) ----

    fn issued_store() -> (
        AdmissionLedger<InMemoryAdmissionLedger>,
        OpaqueId,
        CanonicalCommitRef,
        OpaqueId,
    ) {
        let mut db = ledger();
        let commit_id = id("commit-1");
        let subject = OpaqueId::new("b".repeat(64)).unwrap();
        let reference = db
            .issue_canonical_commit(
                &commit_id,
                &IssuerId::new(DEV_BASELINE_ISSUER).unwrap(),
                &subject,
                "2026-11-22T00:00:00Z",
            )
            .unwrap();
        (db, commit_id, reference, subject)
    }

    #[test]
    fn validator_confirms_a_matching_record() {
        let (db, cursor, reference, subject) = issued_store();
        assert_eq!(
            db.validate_canonical_commit(&cursor, &reference, &subject),
            Ok(true)
        );
    }

    #[test]
    fn validator_reports_false_for_a_subject_digest_mismatch() {
        let (db, cursor, reference, _) = issued_store();
        let other = OpaqueId::new("c".repeat(64)).unwrap();
        assert_eq!(
            db.validate_canonical_commit(&cursor, &reference, &other),
            Ok(false),
            "a readable, matching record with a different subject is a content mismatch"
        );
    }

    #[test]
    fn validator_reports_a_missing_record_as_an_error_not_false() {
        let (db, cursor, reference, subject) = issued_store();
        let absent = id("commit-never-issued");
        let forged = CanonicalCommitRef::from_issued_data(CanonicalCommitData {
            commit_id: absent.clone(),
            issuer: IssuerId::new(DEV_BASELINE_ISSUER).unwrap(),
            subject_digest: subject.clone(),
            issued_at: "2026-11-22T00:00:00Z".into(),
        })
        .unwrap();
        assert_eq!(
            db.validate_canonical_commit(&absent, &forged, &subject),
            Err(CanonicalCommitValidationError::RecordMissing)
        );
        // The issued row still validates; the forged one did not disturb it.
        assert_eq!(
            db.validate_canonical_commit(&cursor, &reference, &subject),
            Ok(true)
        );
    }

    #[test]
    fn validator_rejects_a_pending_reference() {
        let (db, cursor, _, subject) = issued_store();
        assert_eq!(
            db.validate_canonical_commit(&cursor, &CanonicalCommitRef::pending_d(), &subject),
            Err(CanonicalCommitValidationError::PendingReference)
        );
    }

    #[test]
    fn validator_rejects_a_cursor_that_does_not_select_the_reference() {
        let (db, _, reference, subject) = issued_store();
        assert_eq!(
            db.validate_canonical_commit(&id("commit-other"), &reference, &subject),
            Err(CanonicalCommitValidationError::CursorMismatch)
        );
    }

    #[test]
    fn validator_rejects_an_issuer_mismatch_as_an_authority_failure() {
        let (db, cursor, reference, subject) = issued_store();
        let db = corrupt_canonical(db, &reference, |row| row.issuer_id = "someone-else".into());
        assert_eq!(
            db.validate_canonical_commit(&cursor, &reference, &subject),
            Err(CanonicalCommitValidationError::UnsupportedIssuer)
        );
    }

    #[test]
    fn issuance_refuses_an_issuer_outside_the_allowlist() {
        let mut db = ledger();
        assert!(matches!(
            db.issue_canonical_commit(
                &id("commit-rogue"),
                &IssuerId::new("someone-else").unwrap(),
                &OpaqueId::new("d".repeat(64)).unwrap(),
                "2026-11-22T00:00:00Z"
            ),
            Err(AdmissionError::InvalidInput(_))
        ));
        // Nothing was written.
        assert_eq!(
            db.validate_canonical_commit(
                &id("commit-rogue"),
                &CanonicalCommitRef::pending_d(),
                &OpaqueId::new("d".repeat(64)).unwrap()
            ),
            Err(CanonicalCommitValidationError::PendingReference)
        );
    }

    #[test]
    fn validator_rejects_a_record_that_disagrees_with_the_reference() {
        let (db, cursor, reference, subject) = issued_store();
        let db = corrupt_canonical(db, &reference, |row| row.subject_digest = "9".repeat(64));
        assert_eq!(
            db.validate_canonical_commit(&cursor, &reference, &subject),
            Err(CanonicalCommitValidationError::RecordMismatch(
                "subject_digest"
            ))
        );

        let (db, cursor, reference, subject) = issued_store();
        let db = corrupt_canonical(db, &reference, |row| {
            row.issued_at = "2026-11-23T00:00:00Z".into()
        });
        assert_eq!(
            db.validate_canonical_commit(&cursor, &reference, &subject),
            Err(CanonicalCommitValidationError::RecordMismatch("issued_at"))
        );
    }

    #[test]
    fn validator_rejects_a_malformed_record() {
        let (db, cursor, reference, subject) = issued_store();
        let db = corrupt_canonical(db, &reference, |row| {
            row.subject_digest = "not-a-digest".into()
        });
        assert_eq!(
            db.validate_canonical_commit(&cursor, &reference, &subject),
            Err(CanonicalCommitValidationError::RecordMalformed)
        );

        let (db, cursor, reference, subject) = issued_store();
        let db = corrupt_canonical(db, &reference, |row| row.issued_at = "yesterday".into());
        assert_eq!(
            db.validate_canonical_commit(&cursor, &reference, &subject),
            Err(CanonicalCommitValidationError::RecordMalformed)
        );
    }

    #[test]
    fn validator_reports_an_unreadable_database_as_an_error() {
        let (db, cursor, reference, subject) = issued_store();
        let db = with_override(
            db,
            ReadOverride {
                unavailable: true,
                ..ReadOverride::default()
            },
        );
        assert_eq!(
            db.validate_canonical_commit(&cursor, &reference, &subject),
            Err(CanonicalCommitValidationError::ReadFailed)
        );
    }

    #[test]
    fn issuance_is_idempotent_only_for_byte_identical_rows() {
        let mut db = ledger();
        let commit_id = id("commit-1");
        let issuer = IssuerId::new(DEV_BASELINE_ISSUER).unwrap();
        let subject = OpaqueId::new("e".repeat(64)).unwrap();
        let first = db
            .issue_canonical_commit(&commit_id, &issuer, &subject, "2026-11-22T00:00:00Z")
            .unwrap();
        let replay = db
            .issue_canonical_commit(&commit_id, &issuer, &subject, "2026-11-22T00:00:00Z")
            .unwrap();
        assert_eq!(first, replay);
        assert!(matches!(
            db.issue_canonical_commit(&commit_id, &issuer, &subject, "2026-11-23T00:00:00Z"),
            Err(AdmissionError::IdempotencyConflict)
        ));
    }

    // ---- authorization decision record and validator ----

    fn issued_authorization_store(
        kind: AuthorizationDecisionKind,
    ) -> (
        AdmissionLedger<InMemoryAdmissionLedger>,
        AuthorizationDecisionRef,
        OpaqueId,
    ) {
        let mut db = ledger();

        let decision_id = id("authorization-decision-1");
        let subject = OpaqueId::new("a".repeat(64)).unwrap();

        let reference = db
            .issue_authorization_decision(
                &decision_id,
                &IssuerId::new(I_DEV_BASELINE_ISSUER).unwrap(),
                &subject,
                "2026-11-22T00:00:00Z",
                kind,
            )
            .unwrap();

        (db, reference, subject)
    }

    #[test]
    fn authorization_validator_accepts_approved_decision() {
        let (db, reference, subject) =
            issued_authorization_store(AuthorizationDecisionKind::Approved);

        assert_eq!(
            db.validate_authorization_decision(&reference, &subject),
            Ok(true)
        );
    }

    #[test]
    fn authorization_validator_accepts_denied_decision() {
        let (db, reference, subject) =
            issued_authorization_store(AuthorizationDecisionKind::Denied);

        assert_eq!(
            db.validate_authorization_decision(&reference, &subject),
            Ok(true)
        );
    }

    #[test]
    fn authorization_validator_accepts_conditional_decision() {
        let (db, reference, subject) =
            issued_authorization_store(AuthorizationDecisionKind::Conditional);

        assert_eq!(
            db.validate_authorization_decision(&reference, &subject),
            Ok(true)
        );
    }

    #[test]
    fn authorization_validator_reports_missing_record_as_error() {
        let (db, reference, subject) =
            issued_authorization_store(AuthorizationDecisionKind::Approved);

        let mut data = reference.data().unwrap().clone();
        data.decision_id = id("authorization-decision-never-issued");

        let missing = AuthorizationDecisionRef::from_issued_data(data).unwrap();

        assert_eq!(
            db.validate_authorization_decision(&missing, &subject),
            Err(AuthorizationDecisionValidationError::RecordMissing)
        );
    }

    #[test]
    fn authorization_validator_rejects_unsupported_issuer() {
        let (db, reference, subject) =
            issued_authorization_store(AuthorizationDecisionKind::Approved);
        let db = corrupt_authorization(db, &reference, |row| row.issuer_id = "someone-else".into());

        assert_eq!(
            db.validate_authorization_decision(&reference, &subject),
            Err(AuthorizationDecisionValidationError::UnsupportedIssuer)
        );
    }

    #[test]
    fn authorization_validator_rejects_subject_digest_reference_mismatch() {
        let (db, reference, subject) =
            issued_authorization_store(AuthorizationDecisionKind::Approved);
        let db = corrupt_authorization(db, &reference, |row| row.subject_digest = "9".repeat(64));

        assert_eq!(
            db.validate_authorization_decision(&reference, &subject),
            Err(AuthorizationDecisionValidationError::RecordMismatch(
                "subject_digest"
            ))
        );
    }

    #[test]
    fn authorization_validator_rejects_issued_at_reference_mismatch() {
        let (db, reference, subject) =
            issued_authorization_store(AuthorizationDecisionKind::Approved);
        let db = corrupt_authorization(db, &reference, |row| {
            row.issued_at = "2026-11-23T00:00:00Z".into()
        });

        assert_eq!(
            db.validate_authorization_decision(&reference, &subject),
            Err(AuthorizationDecisionValidationError::RecordMismatch(
                "issued_at"
            ))
        );
    }

    #[test]
    fn authorization_validator_rejects_decision_kind_reference_mismatch() {
        let (db, reference, subject) =
            issued_authorization_store(AuthorizationDecisionKind::Approved);
        let db = corrupt_authorization(db, &reference, |row| row.decision_kind = "Denied".into());

        assert_eq!(
            db.validate_authorization_decision(&reference, &subject),
            Err(AuthorizationDecisionValidationError::RecordMismatch(
                "decision_kind"
            ))
        );
    }

    #[test]
    fn authorization_validator_reports_dropped_table_as_read_failed() {
        let (db, reference, subject) =
            issued_authorization_store(AuthorizationDecisionKind::Approved);
        let db = with_override(
            db,
            ReadOverride {
                unavailable: true,
                ..ReadOverride::default()
            },
        );

        assert_eq!(
            db.validate_authorization_decision(&reference, &subject),
            Err(AuthorizationDecisionValidationError::ReadFailed)
        );
    }

    #[test]
    fn authorization_decision_kind_returns_denied_without_rejecting_it() {
        let (db, reference, _) = issued_authorization_store(AuthorizationDecisionKind::Denied);

        assert_eq!(
            db.authorization_decision_kind(&reference),
            Ok(AuthorizationDecisionKind::Denied)
        );
    }

    #[test]
    fn authorization_decision_writer_persists_canonical_pascal_case_kinds() {
        let cases = [
            (AuthorizationDecisionKind::Approved, "Approved"),
            (AuthorizationDecisionKind::Denied, "Denied"),
            (AuthorizationDecisionKind::Conditional, "Conditional"),
        ];

        for (kind, expected) in cases {
            let (db, reference, _) = issued_authorization_store(kind);
            let decision_id = reference.data().unwrap().decision_id.as_str();

            let stored = db
                .port()
                .authorization_decision(decision_id)
                .unwrap()
                .unwrap()
                .decision_kind;

            assert_eq!(
                stored, expected,
                "writer must persist the canonical decision_kind literal"
            );
        }
    }

    #[test]
    fn authorization_decision_validator_rejects_legacy_lowercase_kind() {
        let (db, reference, subject) =
            issued_authorization_store(AuthorizationDecisionKind::Denied);
        let db = corrupt_authorization(db, &reference, |row| row.decision_kind = "denied".into());

        assert_eq!(
            db.validate_authorization_decision(&reference, &subject),
            Err(AuthorizationDecisionValidationError::RecordMalformed)
        );
    }

    #[test]
    fn authorization_validator_returns_false_only_for_expected_digest_mismatch() {
        let (db, reference, _) = issued_authorization_store(AuthorizationDecisionKind::Approved);

        let other = OpaqueId::new("c".repeat(64)).unwrap();

        assert_eq!(
            db.validate_authorization_decision(&reference, &other),
            Ok(false)
        );
    }

    #[test]
    fn authorization_issuance_is_idempotent_only_for_identical_rows() {
        let mut db = ledger();

        let decision_id = id("authorization-decision-replay");
        let issuer = IssuerId::new(I_DEV_BASELINE_ISSUER).unwrap();
        let subject = OpaqueId::new("d".repeat(64)).unwrap();

        let first = db
            .issue_authorization_decision(
                &decision_id,
                &issuer,
                &subject,
                "2026-11-22T00:00:00Z",
                AuthorizationDecisionKind::Approved,
            )
            .unwrap();

        let replay = db
            .issue_authorization_decision(
                &decision_id,
                &issuer,
                &subject,
                "2026-11-22T00:00:00Z",
                AuthorizationDecisionKind::Approved,
            )
            .unwrap();

        assert_eq!(first, replay);

        assert!(matches!(
            db.issue_authorization_decision(
                &decision_id,
                &issuer,
                &subject,
                "2026-11-22T00:00:00Z",
                AuthorizationDecisionKind::Denied,
            ),
            Err(AdmissionError::IdempotencyConflict)
        ));
    }

    #[test]
    fn a_request_row_written_before_the_reference_existed_decodes_as_pending() {
        // §6: the field is additive and defaults to the legacy marker, which
        // never validates. The stored JSON below is the pre-change shape.
        let legacy = r#"{
            "producer_work_item_id":"work-1","producer_class":"compiler",
            "producer_identity":"producer-identity","source_refs":["event-1"],
            "source_lineage_digest":"lineage-1",
            "scope_refs":[{"scope_id":"scope-1","scope_kind":"User","namespace_key":"user:scope-1"}],
            "operation_id":"operation-1","correlation_id":"correlation-1","causation_id":null,
            "admission_canonical_commit_cursor":"cursor-1",
            "observed_fence_cursor":"fence-observation-0","permission_epoch":"permission-epoch-1",
            "request_digest":"request-digest-1","producer_schema_version":"v1"
        }"#;
        let request: ProducerRegistrationRequest = decode(legacy).unwrap();
        assert!(request.canonical_commit_ref.is_pending());
    }
    // ---- attestor record and validator ----

    fn issued_attestor_store() -> (
        AdmissionLedger<InMemoryAdmissionLedger>,
        AttestorRef,
        OpaqueId,
    ) {
        let mut db = ledger();

        let attestation_id = id("attestation-1");
        let subject = OpaqueId::new("a".repeat(64)).unwrap();

        let reference = db
            .issue_attestation(
                &attestation_id,
                &IssuerId::new(I_DEV_BASELINE_ATTESTOR).unwrap(),
                &subject,
                "2026-11-22T00:00:00Z",
            )
            .unwrap();

        (db, reference, subject)
    }

    #[test]
    fn attestor_validator_accepts_issued_attestation() {
        let (db, reference, subject) = issued_attestor_store();

        assert_eq!(db.validate_attestor(&reference, &subject), Ok(()));
    }

    #[test]
    fn attestor_validator_rejects_pending_reference() {
        let db = ledger();
        let subject = OpaqueId::new("a".repeat(64)).unwrap();

        assert_eq!(
            db.validate_attestor(&AttestorRef::pending_i(), &subject),
            Err(AttestorValidationError::PendingReference)
        );
    }

    #[test]
    fn attestor_validator_reports_missing_record() {
        let (db, reference, subject) = issued_attestor_store();

        let mut data = reference.data().unwrap().clone();
        data.attestation_id = id("attestation-never-issued");

        let missing = AttestorRef::from_issued_data(data).unwrap();

        assert_eq!(
            db.validate_attestor(&missing, &subject),
            Err(AttestorValidationError::RecordMissing)
        );
    }

    #[test]
    fn attestor_validator_rejects_unsupported_issuer() {
        let (db, reference, subject) = issued_attestor_store();
        let db = corrupt_attestation(db, &reference, |row| row.issuer_id = "someone-else".into());

        assert_eq!(
            db.validate_attestor(&reference, &subject),
            Err(AttestorValidationError::UnsupportedIssuer)
        );
    }

    /// The sibling test above rewrites the issuer to `'someone-else'`, which is
    /// refused by either baseline constant, so it cannot tell which one the
    /// stored-row guard compares against. This one writes the decision issuer
    /// into the row: if the guard ever drifts back to `I_DEV_BASELINE_ISSUER`,
    /// the row becomes valid and this test fails.
    #[test]
    fn attestor_validator_rejects_decision_issuer_on_stored_row() {
        let (db, reference, subject) = issued_attestor_store();
        let db = corrupt_attestation(db, &reference, |row| {
            row.issuer_id = I_DEV_BASELINE_ISSUER.into()
        });

        assert_eq!(
            db.validate_attestor(&reference, &subject),
            Err(AttestorValidationError::UnsupportedIssuer)
        );
    }

    #[test]
    fn attestor_validator_rejects_malformed_subject_digest() {
        let (db, reference, subject) = issued_attestor_store();
        let db = corrupt_attestation(db, &reference, |row| {
            row.subject_digest = "not-a-digest".into()
        });

        assert_eq!(
            db.validate_attestor(&reference, &subject),
            Err(AttestorValidationError::RecordMalformed)
        );
    }

    #[test]
    fn attestor_validator_rejects_malformed_issued_at() {
        let (db, reference, subject) = issued_attestor_store();
        let db = corrupt_attestation(db, &reference, |row| row.issued_at = "yesterday".into());

        assert_eq!(
            db.validate_attestor(&reference, &subject),
            Err(AttestorValidationError::RecordMalformed)
        );
    }

    #[test]
    fn attestor_validator_rejects_nonempty_signature() {
        let (db, reference, subject) = issued_attestor_store();
        let db = corrupt_attestation(db, &reference, |row| row.signature = "non-empty".into());

        assert_eq!(
            db.validate_attestor(&reference, &subject),
            Err(AttestorValidationError::RecordMalformed)
        );
    }

    #[test]
    fn attestor_validator_rejects_subject_digest_reference_mismatch() {
        let (db, reference, subject) = issued_attestor_store();
        let db = corrupt_attestation(db, &reference, |row| row.subject_digest = "b".repeat(64));

        assert_eq!(
            db.validate_attestor(&reference, &subject),
            Err(AttestorValidationError::RecordMismatch("subject_digest"))
        );
    }

    #[test]
    fn attestor_validator_rejects_issued_at_reference_mismatch() {
        let (db, reference, subject) = issued_attestor_store();
        let db = corrupt_attestation(db, &reference, |row| {
            row.issued_at = "2026-11-23T00:00:00Z".into()
        });

        assert_eq!(
            db.validate_attestor(&reference, &subject),
            Err(AttestorValidationError::RecordMismatch("issued_at"))
        );
    }

    #[test]
    fn attestor_validator_rejects_expected_subject_digest_mismatch() {
        let (db, reference, _) = issued_attestor_store();
        let other_digest = OpaqueId::new("c".repeat(64)).unwrap();

        assert_eq!(
            db.validate_attestor(&reference, &other_digest),
            Err(AttestorValidationError::RecordMismatch(
                "expected_subject_digest"
            ))
        );
    }

    #[test]
    fn attestor_validator_reports_read_failure() {
        let (db, reference, subject) = issued_attestor_store();
        let db = with_override(
            db,
            ReadOverride {
                unavailable: true,
                ..ReadOverride::default()
            },
        );

        assert_eq!(
            db.validate_attestor(&reference, &subject),
            Err(AttestorValidationError::ReadFailed)
        );
    }

    #[test]
    fn attestor_issuance_rejects_replay_with_different_digest() {
        let mut db = ledger();
        let attestation_id = id("attestation-replay-digest");
        let issuer = IssuerId::new(I_DEV_BASELINE_ATTESTOR).unwrap();
        let subject = OpaqueId::new("a".repeat(64)).unwrap();
        let other_subject = OpaqueId::new("b".repeat(64)).unwrap();

        db.issue_attestation(&attestation_id, &issuer, &subject, "2026-11-22T00:00:00Z")
            .unwrap();

        assert!(matches!(
            db.issue_attestation(
                &attestation_id,
                &issuer,
                &other_subject,
                "2026-11-22T00:00:00Z",
            ),
            Err(AdmissionError::IdempotencyConflict)
        ));
    }

    #[test]
    fn attestor_issuance_rejects_replay_with_different_issued_at() {
        let mut db = ledger();
        let attestation_id = id("attestation-replay-issued-at");
        let issuer = IssuerId::new(I_DEV_BASELINE_ATTESTOR).unwrap();
        let subject = OpaqueId::new("a".repeat(64)).unwrap();

        db.issue_attestation(&attestation_id, &issuer, &subject, "2026-11-22T00:00:00Z")
            .unwrap();

        assert!(matches!(
            db.issue_attestation(&attestation_id, &issuer, &subject, "2026-11-23T00:00:00Z",),
            Err(AdmissionError::IdempotencyConflict)
        ));
    }

    #[test]
    fn attestor_issuance_rejects_replay_when_stored_signature_changed() {
        let mut db = ledger();
        let attestation_id = id("attestation-replay-signature");
        let issuer = IssuerId::new(I_DEV_BASELINE_ATTESTOR).unwrap();
        let subject = OpaqueId::new("a".repeat(64)).unwrap();

        let reference = db
            .issue_attestation(&attestation_id, &issuer, &subject, "2026-11-22T00:00:00Z")
            .unwrap();

        let mut db = corrupt_attestation(db, &reference, |row| row.signature = "x".into());

        assert!(matches!(
            db.issue_attestation(&attestation_id, &issuer, &subject, "2026-11-22T00:00:00Z",),
            Err(AdmissionError::IdempotencyConflict)
        ));
    }

    #[test]
    fn attestor_issuance_rejects_unsupported_issuer_input() {
        let mut db = ledger();
        let attestation_id = id("attestation-invalid-issuer");
        let issuer = IssuerId::new("someone-else").unwrap();
        let subject = OpaqueId::new("a".repeat(64)).unwrap();

        assert!(matches!(
            db.issue_attestation(&attestation_id, &issuer, &subject, "2026-11-22T00:00:00Z",),
            Err(AdmissionError::InvalidInput(_))
        ));
    }

    #[test]
    fn attestor_issuance_rejects_decision_issuer() {
        let mut db = ledger();
        let attestation_id = id("attestation-decision-issuer");
        let issuer = IssuerId::new(I_DEV_BASELINE_ISSUER).unwrap();
        let subject = OpaqueId::new("a".repeat(64)).unwrap();

        let error = db
            .issue_attestation(&attestation_id, &issuer, &subject, "2026-11-22T00:00:00Z")
            .expect_err("the decision issuer must be refused on the attestor path");

        assert!(
            matches!(
                &error,
                AdmissionError::InvalidInput(m)
                    if *m == "attestor issuer is not on the I dev-baseline allowlist"
            ),
            "expected the writer's allowlist refusal, got {error:?}"
        );
    }

    #[test]
    fn attestor_issuance_rejects_non_hex_subject_digest_input() {
        let mut db = ledger();
        let attestation_id = id("attestation-invalid-digest");
        let issuer = IssuerId::new(I_DEV_BASELINE_ATTESTOR).unwrap();
        let subject = id("not-a-digest");

        assert!(matches!(
            db.issue_attestation(&attestation_id, &issuer, &subject, "2026-11-22T00:00:00Z",),
            Err(AdmissionError::InvalidInput(_))
        ));
    }

    #[test]
    fn attestor_issuance_rejects_non_rfc3339_issued_at_input() {
        let mut db = ledger();
        let attestation_id = id("attestation-invalid-issued-at");
        let issuer = IssuerId::new(I_DEV_BASELINE_ATTESTOR).unwrap();
        let subject = OpaqueId::new("a".repeat(64)).unwrap();

        assert!(matches!(
            db.issue_attestation(&attestation_id, &issuer, &subject, "yesterday",),
            Err(AdmissionError::InvalidInput(_))
        ));
    }

    #[test]
    fn authorization_decision_kind_rejects_reference_kind_mismatch() {
        let (db, reference, _) = issued_authorization_store(AuthorizationDecisionKind::Approved);
        let db = corrupt_authorization(db, &reference, |row| row.decision_kind = "Denied".into());

        assert_eq!(
            db.authorization_decision_kind(&reference),
            Err(AuthorizationDecisionValidationError::RecordMismatch(
                "decision_kind"
            ))
        );
    }
    #[test]
    fn attestor_issuance_accepts_an_identical_replay() {
        let mut db = ledger();
        let attestation_id = id("attestation-replay-identical");
        let issuer = IssuerId::new(I_DEV_BASELINE_ATTESTOR).unwrap();
        let subject = OpaqueId::new("a".repeat(64)).unwrap();

        let first = db
            .issue_attestation(&attestation_id, &issuer, &subject, "2026-11-22T00:00:00Z")
            .unwrap();
        let second = db
            .issue_attestation(&attestation_id, &issuer, &subject, "2026-11-22T00:00:00Z")
            .unwrap();

        assert_eq!(first, second);
        assert_eq!(db.validate_attestor(&second, &subject), Ok(()));
    }

    /// §3.1 keeps two tables so an attestation id cannot be mistaken for a
    /// decision id. Same string in both tables, no collision, both validators
    /// still work.
    #[test]
    fn attestor_and_decision_ids_are_separate_namespaces() {
        let mut db = ledger();
        let shared = id("same-id-both-tables");
        let attestor_issuer = IssuerId::new(I_DEV_BASELINE_ATTESTOR).unwrap();
        let decision_issuer = IssuerId::new(I_DEV_BASELINE_ISSUER).unwrap();
        let subject = OpaqueId::new("a".repeat(64)).unwrap();

        let attestation = db
            .issue_attestation(&shared, &attestor_issuer, &subject, "2026-11-22T00:00:00Z")
            .unwrap();
        let decision = db
            .issue_authorization_decision(
                &shared,
                &decision_issuer,
                &subject,
                "2026-11-22T00:00:00Z",
                AuthorizationDecisionKind::Approved,
            )
            .unwrap();

        assert_eq!(db.validate_attestor(&attestation, &subject), Ok(()));
        assert_eq!(
            db.validate_authorization_decision(&decision, &subject),
            Ok(true)
        );
    }

    /// The same forgery, on the two tables that had stopped reading `signature`.
    ///
    /// `canonical_commits` and `authorization_decisions` declared the column,
    /// wrote `''` into it, and never fetched it back, so a row whose signature
    /// had been changed satisfied every check the validators performed. Both are
    /// older than the attestation path and neither had a test that could tell
    /// the difference; these two are that test.
    #[test]
    fn a_forged_signature_is_malformed_on_canonical_commits() {
        let mut store = ledger();
        let commit_id = id("commit-forged");
        let issuer = IssuerId::new(memory_domain::DEV_BASELINE_ISSUER).unwrap();
        let subject = id(&"a".repeat(64));

        let reference = store
            .issue_canonical_commit(&commit_id, &issuer, &subject, "2026-11-22T00:00:00Z")
            .unwrap();
        assert_eq!(
            store.validate_canonical_commit(&commit_id, &reference, &subject),
            Ok(true)
        );

        let mut store = corrupt_canonical(store, &reference, |row| row.signature = "forged".into());

        assert!(
            matches!(
                store.validate_canonical_commit(&commit_id, &reference, &subject),
                Err(CanonicalCommitValidationError::RecordMalformed)
            ),
            "a forged canonical commit must not validate"
        );
        assert!(
            matches!(
                store.issue_canonical_commit(&commit_id, &issuer, &subject, "2026-11-22T00:00:00Z"),
                Err(AdmissionError::IdempotencyConflict)
            ),
            "a replay against a forged canonical commit must conflict"
        );
    }

    #[test]
    fn a_forged_signature_is_malformed_on_authorization_decisions() {
        let mut store = ledger();
        let decision_id = id("decision-forged");
        let issuer = IssuerId::new(memory_domain::I_DEV_BASELINE_ISSUER).unwrap();
        let subject = id(&"a".repeat(64));
        let kind = AuthorizationDecisionKind::Approved;

        let reference = store
            .issue_authorization_decision(
                &decision_id,
                &issuer,
                &subject,
                "2026-11-22T00:00:00Z",
                kind,
            )
            .unwrap();
        assert_eq!(
            store.validate_authorization_decision(&reference, &subject),
            Ok(true)
        );

        let mut store =
            corrupt_authorization(store, &reference, |row| row.signature = "forged".into());

        assert!(
            matches!(
                store.validate_authorization_decision(&reference, &subject),
                Err(AuthorizationDecisionValidationError::RecordMalformed)
            ),
            "a forged authorization decision must not validate"
        );
        assert!(
            matches!(
                store.issue_authorization_decision(
                    &decision_id,
                    &issuer,
                    &subject,
                    "2026-11-22T00:00:00Z",
                    kind
                ),
                Err(AdmissionError::IdempotencyConflict)
            ),
            "a replay against a forged decision must conflict"
        );
    }

    /// §3 distinguishes "request may have committed; resolve by the stable
    /// ProducerWorkItemId/digest" from an operation that already entered
    /// UNKNOWN reconciliation. Collapsing both into `OutcomeUnknownFailClosed`
    /// loses the information needed to resolve the outstanding operation.
    #[test]
    fn d_registration_pending_requires_outcome_resolution() {
        assert_eq!(
            barrier_meaning(WorkState::DRegistrationPending),
            BarrierMeaning::RegistrationOutcomeMustBeResolved
        );
        assert_eq!(
            barrier_meaning(WorkState::UnknownReconciliation),
            BarrierMeaning::OutcomeUnknownFailClosed
        );
    }

    /// §4: "Any ambiguous D operation result: `*_PENDING -> UNKNOWN_RECONCILIATION`;
    /// do not advance, dispatch or expose until same operation identity resolves."
    /// `PublicationGatePending` is a `*_PENDING` state, so a lost publication ACK
    /// must be representable without faking success or a safe abort.
    #[test]
    fn publication_gate_pending_can_enter_unknown_reconciliation() {
        assert!(
            legal_transition(
                WorkState::PublicationGatePending,
                WorkState::UnknownReconciliation
            ),
            "an ambiguous publication acknowledgement must enter UNKNOWN"
        );
        assert!(
            legal_transition(
                WorkState::UnknownReconciliation,
                WorkState::PublicationGatePending
            ),
            "reconciliation must permit retry of the original publication operation"
        );
    }

    /// §2 lists suppression exits only for Accepted/Queued/Leased/Running/Staged
    /// and §4 restricts them to `*_PRIVATE` states. A publication decision whose
    /// outcome is unknown is neither success nor a safe abort, so
    /// `PublicationGatePending -> SuppressedQuarantined` is not a legal edge.
    #[test]
    fn publication_gate_pending_cannot_be_suppressed() {
        assert!(
            !legal_transition(
                WorkState::PublicationGatePending,
                WorkState::SuppressedQuarantined
            ),
            "an unresolved publication decision must not become suppressed"
        );
    }

    #[test]
    fn install_fence_advances_both_counters_and_persists_them() {
        let mut db = ledger();
        let observed = db.observe_fence().unwrap();
        let installed = db.install_fence(observed.protocol_sequence).unwrap();
        assert_eq!(installed.fence_generation, observed.fence_generation + 1);
        assert_eq!(installed.protocol_sequence, observed.protocol_sequence + 1);
        assert_eq!(db.observe_fence().unwrap(), installed);
    }

    #[test]
    fn install_fence_rejects_a_stale_observed_sequence() {
        let mut db = ledger();
        let observed = db.observe_fence().unwrap();
        db.install_fence(observed.protocol_sequence).unwrap();
        assert!(matches!(
            db.install_fence(observed.protocol_sequence),
            Err(AdmissionError::StaleProtocol { expected, actual })
                if expected == observed.protocol_sequence
                    && actual == observed.protocol_sequence + 1
        ));
    }

    #[test]
    fn final_gate_rejects_a_receipt_set_that_differs_from_stored_edges() {
        let mut db = ledger();
        register_work(&mut db, producer()).unwrap();
        let first = db
            .register_dependency(dependency("dep-1", "source-1"))
            .unwrap();
        db.register_dependency(dependency("dep-2", "source-2"))
            .unwrap();
        let observed = db.observe_fence().unwrap();
        assert!(matches!(
            db.final_publication_gate(gate(observed, vec![first.receipt_id])),
            Err(AdmissionError::ReceiptMismatch)
        ));
        assert!(!db
            .is_artifact_visible(&id("artifact-1"), &id("artifact-version-1"))
            .unwrap());
    }

    #[test]
    fn final_gate_consumes_the_protocol_sequence_exactly_once() {
        let mut db = ledger();
        register_work(&mut db, producer()).unwrap();
        let first = db
            .register_dependency(dependency("dep-1", "source-1"))
            .unwrap();
        let second = db
            .register_dependency(dependency("dep-2", "source-2"))
            .unwrap();
        let observed = db.observe_fence().unwrap();
        let request = gate(observed, vec![first.receipt_id, second.receipt_id]);
        let receipt = db.final_publication_gate(request.clone()).unwrap();
        assert_eq!(db.final_publication_gate(request.clone()).unwrap(), receipt);

        let mut next = request;
        next.publication_operation_id = id("publication-op-2");
        next.request_digest = "publication-digest-2".into();
        assert!(matches!(
            db.final_publication_gate(next),
            Err(AdmissionError::StaleProtocol { .. })
        ));
    }

    #[test]
    fn final_gate_replay_with_a_changed_digest_is_an_idempotency_conflict() {
        let mut db = ledger();
        register_work(&mut db, producer()).unwrap();
        let first = db
            .register_dependency(dependency("dep-1", "source-1"))
            .unwrap();
        let second = db
            .register_dependency(dependency("dep-2", "source-2"))
            .unwrap();
        let observed = db.observe_fence().unwrap();
        let request = gate(observed, vec![first.receipt_id, second.receipt_id]);
        db.final_publication_gate(request.clone()).unwrap();

        let mut replay = request;
        replay.request_digest = "publication-digest-changed".into();
        assert!(matches!(
            db.final_publication_gate(replay),
            Err(AdmissionError::IdempotencyConflict)
        ));
    }

    #[test]
    fn dependency_registration_rejects_an_unknown_work_item() {
        let mut db = ledger();
        let mut request = dependency("dep-1", "source-1");
        request.producer_work_item_id = id("work-missing");
        assert!(matches!(
            db.register_dependency(request),
            Err(AdmissionError::NotFound)
        ));
        assert_eq!(db.dependency_ledger_count().unwrap(), 0);
    }
}
