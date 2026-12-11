//! Admission ledger capability port (V3 `#2180`, first stage).
//!
//! Backend-neutral: no SQL, no connection handle, no SQLite error type. The
//! physical schema, the eight `BEGIN IMMEDIATE` transactions and the WAL setup
//! live in `memory-event-store-sqlite`; this module only names the typed reads,
//! writes and the transaction callback the compiler's business rules run in.

/// Backend classification. Callers translate these into their own business
/// errors; no variant is a success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionPortError {
    /// The requested row does not exist.
    MissingRecord,
    /// A primary-key or unique insert conflicted with an existing row.
    UniqueConflict,
    /// The database could not be opened or read.
    StorageUnavailable,
    /// The transaction could not start or commit.
    TransactionAborted,
}

/// One `producer_work` row, columns only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProducerWorkRow {
    pub request_digest: String,
    pub request_json: String,
    pub receipt_json: String,
    pub state_json: String,
}

/// One `dependency_edges` row, columns only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DependencyEdgeRow {
    pub request_digest: String,
    pub request_json: String,
    pub receipt_json: String,
}

/// The `admission_meta` singleton.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MetaRow {
    pub fence_generation: u64,
    pub protocol_sequence: u64,
}

/// One `publication_receipts` row's mutable columns.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicationRow {
    pub request_digest: String,
    pub receipt_json: String,
}

/// One `canonical_commits` row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalCommitRow {
    pub issuer_id: String,
    pub subject_digest: String,
    pub issued_at: String,
    pub signature: String,
}

/// One `authorization_decisions` row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationDecisionRow {
    pub issuer_id: String,
    pub subject_digest: String,
    pub issued_at: String,
    pub decision_kind: String,
    pub signature: String,
}

/// One `i_attestations` row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttestationRow {
    pub issuer_id: String,
    pub subject_digest: String,
    pub issued_at: String,
    pub signature: String,
}

/// The columns of one `dependency_edges` insert, grouped because the row has
/// more positional fields than a readable argument list allows.
#[derive(Clone, Copy, Debug)]
pub struct DependencyInsert<'a> {
    pub dependency_id: &'a str,
    pub artifact_ref: &'a str,
    pub artifact_version: &'a str,
    pub work_item_id: &'a str,
    pub request_digest: &'a str,
    pub request_json: &'a str,
    pub receipt_json: &'a str,
}

/// Typed operations available inside one open immediate transaction.
///
/// Reads return `Ok(None)` for an absent row so the caller keeps the existing
/// "missing row vs unreadable database" distinction; only storage failures are
/// `Err`.
pub trait AdmissionTx {
    fn producer_work(
        &self,
        work_item_id: &str,
    ) -> Result<Option<ProducerWorkRow>, AdmissionPortError>;

    fn update_producer_work_state(
        &mut self,
        work_item_id: &str,
        state_json: &str,
    ) -> Result<(), AdmissionPortError>;

    fn insert_producer_work(
        &mut self,
        work_item_id: &str,
        request_digest: &str,
        request_json: &str,
        state_json: &str,
    ) -> Result<u64, AdmissionPortError>;

    fn update_producer_work_receipt(
        &mut self,
        work_item_id: &str,
        receipt_json: &str,
    ) -> Result<(), AdmissionPortError>;

    fn producer_work_exists(&self, work_item_id: &str) -> Result<bool, AdmissionPortError>;

    fn is_producer_registered(&self, producer_id: &str) -> Result<bool, AdmissionPortError>;

    fn dependency_by_id(
        &self,
        dependency_id: &str,
    ) -> Result<Option<DependencyEdgeRow>, AdmissionPortError>;

    fn dependency_edges_for_artifact(
        &self,
        artifact_ref: &str,
        artifact_version: &str,
    ) -> Result<Vec<DependencyEdgeRow>, AdmissionPortError>;

    fn insert_dependency(&mut self, row: DependencyInsert<'_>) -> Result<(), AdmissionPortError>;

    fn meta(&self) -> Result<MetaRow, AdmissionPortError>;

    fn update_meta(
        &mut self,
        fence_generation: u64,
        protocol_sequence: u64,
    ) -> Result<(), AdmissionPortError>;

    fn publication_by_id(
        &self,
        publication_id: &str,
    ) -> Result<Option<PublicationRow>, AdmissionPortError>;

    fn insert_publication(
        &mut self,
        publication_id: &str,
        artifact_ref: &str,
        artifact_version: &str,
        request_digest: &str,
        receipt_json: &str,
    ) -> Result<(), AdmissionPortError>;

    fn canonical_commit(
        &self,
        commit_id: &str,
    ) -> Result<Option<CanonicalCommitRow>, AdmissionPortError>;

    fn insert_canonical_commit(
        &mut self,
        commit_id: &str,
        issuer_id: &str,
        subject_digest: &str,
        issued_at: &str,
        signature: &str,
    ) -> Result<(), AdmissionPortError>;

    fn authorization_decision(
        &self,
        decision_id: &str,
    ) -> Result<Option<AuthorizationDecisionRow>, AdmissionPortError>;

    fn insert_authorization_decision(
        &mut self,
        decision_id: &str,
        issuer_id: &str,
        subject_digest: &str,
        issued_at: &str,
        decision_kind: &str,
        signature: &str,
    ) -> Result<(), AdmissionPortError>;

    fn attestation(
        &self,
        attestation_id: &str,
    ) -> Result<Option<AttestationRow>, AdmissionPortError>;

    fn insert_attestation(
        &mut self,
        attestation_id: &str,
        issuer_id: &str,
        subject_digest: &str,
        issued_at: &str,
        signature: &str,
    ) -> Result<(), AdmissionPortError>;
}

/// The admission ledger. One implementation owns one physical database.
///
/// `with_immediate_tx` is the only way to write. It opens exactly one
/// `BEGIN IMMEDIATE`, runs the caller's business rule, commits on `Ok` and
/// rolls back on `Err`. The generic callback keeps the compiler's error type
/// without erasing it into a string or a bool.
///
/// TEMPORARY SHAPE (RT-19 stage 2, V3 `#2180`): a port method must never start
/// a transaction on its own; the transaction must be handed in by the caller.
/// `BR-01`'s `ActiveWriteTx` lives in `memory-storage-sqlite`, which this
/// contract crate cannot depend on, so the callback form above is the stand-in
/// and the adapter exposes `begin_immediate`/`commit` for callers that already
/// own the unit of work. Convergence: `memory-event-store` gains a `WriteTx`
/// (UoW-associated) trait, `memory-event-store-sqlite` implements it over
/// `ActiveWriteTx<'conn>`, `with_immediate_tx` is deleted, and no port method
/// remains able to open a transaction.
pub trait AdmissionLedgerPort {
    fn initialize(&mut self) -> Result<(), AdmissionPortError>;

    fn insert_producer(
        &mut self,
        producer_id: &str,
        registered_at: &str,
        registry_digest: &str,
    ) -> Result<(), AdmissionPortError>;

    fn is_producer_registered(&self, producer_id: &str) -> Result<bool, AdmissionPortError>;

    fn producer_work(
        &self,
        work_item_id: &str,
    ) -> Result<Option<ProducerWorkRow>, AdmissionPortError>;

    fn producer_work_exists(&self, work_item_id: &str) -> Result<bool, AdmissionPortError>;

    fn dependency_edges_for_artifact(
        &self,
        artifact_ref: &str,
        artifact_version: &str,
    ) -> Result<Vec<DependencyEdgeRow>, AdmissionPortError>;

    fn producer_ledger_count(&self) -> Result<u64, AdmissionPortError>;

    fn dependency_ledger_count(&self) -> Result<u64, AdmissionPortError>;

    fn publication_receipt_count(&self) -> Result<u64, AdmissionPortError>;

    fn is_artifact_visible(
        &self,
        artifact_ref: &str,
        artifact_version: &str,
    ) -> Result<bool, AdmissionPortError>;

    fn publication_by_id(
        &self,
        publication_id: &str,
    ) -> Result<Option<PublicationRow>, AdmissionPortError>;

    fn meta(&self) -> Result<MetaRow, AdmissionPortError>;

    fn canonical_commit(
        &self,
        commit_id: &str,
    ) -> Result<Option<CanonicalCommitRow>, AdmissionPortError>;

    fn authorization_decision(
        &self,
        decision_id: &str,
    ) -> Result<Option<AuthorizationDecisionRow>, AdmissionPortError>;

    fn attestation(
        &self,
        attestation_id: &str,
    ) -> Result<Option<AttestationRow>, AdmissionPortError>;

    fn with_immediate_tx<T, E, F>(&mut self, body: F) -> Result<T, E>
    where
        F: FnOnce(&mut dyn AdmissionTx) -> Result<T, E>,
        E: From<AdmissionPortError>;
}
