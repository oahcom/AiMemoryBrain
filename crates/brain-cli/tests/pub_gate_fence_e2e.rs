// crates/brain-cli/tests/pub_gate_fence_e2e.rs
use memory_compiler::admission::{
    AdmissionLedger, DependencyRegistrationRequest, ProducerRegistrationRequest,
    RegistrationDisposition,
};

use memory_compiler::authoritative_fence::{
    AuthoritativeCompilerFenceGate, AuthoritativeFencePublicationAuthority,
};

use memory_compiler::{
    AcceptedEvent, CompilerError, ExtractionStage, Identity, IngestionStage, MemoryCompiler,
    NormalizationStage, ProducerWorkItemId, PublicationAuthority, PublicationDisposition,
    PublicationProof, StagedDerivative, StagingInput, Visibility, WorkerLease,
};
use memory_domain::{CanonicalCommitRef, OpaqueId, ScopeKind, ScopeRef};

use memory_event_store_sqlite::authoritative_fence::{
    AuthoritativeFenceProjection, AuthoritativeForgetFence, D_AUTHORITY_ISSUER,
};
use memory_event_store_sqlite::SqliteAdmissionLedger;

use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

const NAMESPACE: &str = "pub-gate-fence-e2e";
const GENERATION: u64 = 1;

fn oid(value: &str) -> OpaqueId {
    OpaqueId::new(value.to_owned()).expect("valid opaque ID")
}

fn identity(value: &str) -> Identity {
    Identity::new(value.to_owned()).expect("valid compiler identity")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: oid("scope-pub-gate"),
        scope_kind: ScopeKind::Project,
        namespace_key: NAMESPACE.to_owned(),
    }
}

fn projection() -> AuthoritativeFenceProjection {
    AuthoritativeFenceProjection {
        namespace_key: NAMESPACE.to_owned(),
        issuer: D_AUTHORITY_ISSUER.to_owned(),
        d_fence_generation: 1,
        d_commit_cursor: 1,
        i_permission_epoch: 1,
        reason_digest: "sha256:pub-gate-fence-test".to_owned(),
    }
}

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "brain-cli-pub-gate-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create isolated test directory");
        Self { path }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn remove_sqlite_files(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let candidate = if suffix.is_empty() {
            path.to_path_buf()
        } else {
            PathBuf::from(format!("{}{suffix}", path.display()))
        };
        let _ = fs::remove_file(candidate);
    }
}

fn event() -> AcceptedEvent {
    let payload = "publication gate fence integration test payload".to_owned();
    let digest = format!("sha256:{:x}", Sha256::digest(payload.as_bytes()));

    AcceptedEvent {
        event_id: identity("event-1"),
        receipt_id: identity("receipt-1"),
        payload_digest: digest,
        payload,
        compile_intent_durable: true,
    }
}

fn lease() -> WorkerLease {
    WorkerLease {
        operation_id: identity("operation-1"),
        worker_id: identity("worker-1"),
        generation: GENERATION,
    }
}

fn producer_identity() -> OpaqueId {
    oid("producer-identity")
}

fn register_compile_inputs(
    store: &mut AdmissionLedger<SqliteAdmissionLedger>,
    producer_work_item_id: &str,
    scopes: Vec<ScopeRef>,
) -> ProducerWorkItemId {
    let producer_id = producer_identity();

    store
        .register_producer(&producer_id, "compiler-test-registry-digest")
        .expect("register producer");

    store
        .register_producer_work(ProducerRegistrationRequest {
            producer_work_item_id: oid(producer_work_item_id),
            producer_class: "compiler".to_owned(),
            producer_identity: producer_id.clone(),
            source_refs: vec![oid("event-1")],
            source_lineage_digest: "lineage-1".to_owned(),
            scope_refs: scopes.clone(),
            operation_id: oid("operation-1"),
            correlation_id: oid("correlation-1"),
            causation_id: Some(oid("cause-1")),
            admission_canonical_commit_cursor: Some(oid("canonical-commit-1")),
            canonical_commit_ref: CanonicalCommitRef::pending_d(),
            observed_fence_cursor: oid("fence-observation-0"),
            permission_epoch: oid("permission-epoch-1"),
            request_digest: "producer-request-1".to_owned(),
            producer_schema_version: "v1".to_owned(),
        })
        .expect("register producer work");

    for (index, source) in ["source-1", "source-2"].iter().enumerate() {
        let suffix = index + 1;
        store
            .register_dependency(DependencyRegistrationRequest {
                dependency_registration_id: oid(&format!("dep-{suffix}")),
                artifact_ref: oid("derivative-1"),
                artifact_version: oid("publication-1"),
                producer_work_item_id: oid(producer_work_item_id),
                derivation_run_id: oid("run-1"),
                source_ref: oid(source),
                source_version: None,
                provenance_ref: oid("provenance-1"),
                scope_refs: scopes.clone(),
                lineage_digest: "lineage-1".to_owned(),
                required_dependency_count: 2,
                request_digest: format!("digest-dep-{suffix}"),
            })
            .expect("register dependency");
    }

    let receipt = store
        .producer_receipt(&oid(producer_work_item_id), &producer_id)
        .expect("read producer receipt");

    assert_eq!(
        receipt.disposition,
        RegistrationDisposition::Accepted,
        "the compile fixture requires an accepted producer admission"
    );

    ProducerWorkItemId::new(oid(producer_work_item_id))
}

fn staging_input(normalized: memory_compiler::NormalizedIR) -> StagingInput {
    StagingInput {
        normalized,
        derivative_id: identity("derivative-1"),
        publication_id: identity("publication-1"),
        dependency_ids: Vec::new(),
        dependency_closure_complete: false,
        producer_admitted: false,
        canonical_commit_cursor_recorded: false,
    }
}

fn compile_fixture<A: PublicationAuthority>(
    directory: &TestDir,
    authority: A,
    scopes: Vec<ScopeRef>,
) -> (
    MemoryCompiler<A, SqliteAdmissionLedger>,
    AcceptedEvent,
    StagingInput,
    WorkerLease,
    ProducerWorkItemId,
) {
    let admission_path = directory.file("admission.sqlite");
    let mut store = AdmissionLedger::new(
        SqliteAdmissionLedger::open(&admission_path).expect("open independent admission ledger"),
    );

    let work_id = register_compile_inputs(&mut store, "work-1", scopes);

    let input_event = event();
    let normalized = NormalizationStage::run(
        ExtractionStage::run(
            IngestionStage::run(input_event.clone(), GENERATION).expect("ingestion stage"),
            GENERATION,
        )
        .expect("extraction stage"),
        GENERATION,
    )
    .expect("normalization stage");

    (
        MemoryCompiler {
            authority,
            admission: store,
        },
        input_event,
        staging_input(normalized),
        lease(),
        work_id,
    )
}

// This authority is deliberately a test-only comparison stub.
// It returns an all-true proof to isolate the authoritative fence behavior.
// It is not evidence that the production publication authority permits visibility.
#[derive(Default)]
struct HarnessAuthority;

impl PublicationAuthority for HarnessAuthority {
    fn obtain_proof(
        &mut self,
        staged: &StagedDerivative,
        lease: &WorkerLease,
    ) -> Result<PublicationProof, CompilerError> {
        Ok(PublicationProof {
            publication_id: staged.publication_id.clone(),
            generation: lease.generation,
            producer_admitted: true,
            dependency_closure_complete: true,
            canonical_commit_confirmed: true,
            storage_prepared_hidden: true,
            publication_participant_admitted: true,
            protected_visibility_authorized: true,
        })
    }
}

// Installs the authoritative projection inside obtain_proof.
// This models a D fence being installed after the first fence observation
// but before the authority returns its publication proof.
struct RaceAuthority {
    fence_path: PathBuf,
    projection: AuthoritativeFenceProjection,
}

impl PublicationAuthority for RaceAuthority {
    fn obtain_proof(
        &mut self,
        staged: &StagedDerivative,
        lease: &WorkerLease,
    ) -> Result<PublicationProof, CompilerError> {
        let fence = AuthoritativeForgetFence::open(&self.fence_path)
            .map_err(|_| CompilerError::AdmissionLedgerFailure)?;

        fence
            .apply_projection(&self.projection)
            .map_err(|_| CompilerError::AdmissionLedgerFailure)?;

        Ok(PublicationProof {
            publication_id: staged.publication_id.clone(),
            generation: lease.generation,
            producer_admitted: true,
            dependency_closure_complete: true,
            canonical_commit_confirmed: true,
            storage_prepared_hidden: true,
            publication_participant_admitted: true,
            protected_visibility_authorized: true,
        })
    }
}

#[test]
fn fenced_namespace_refuses_publication_at_the_real_gate() {
    let directory = TestDir::new("fenced");
    let fence_path = directory.file("authoritative-fence.sqlite");

    let fence =
        AuthoritativeForgetFence::open(&fence_path).expect("open authoritative fence database");
    fence
        .apply_projection(&projection())
        .expect("install authoritative D/I projection");

    let gate = AuthoritativeCompilerFenceGate::from_fence(
        AuthoritativeForgetFence::open(&fence_path).expect("open compiler fence gate"),
    );

    let authority =
        AuthoritativeFencePublicationAuthority::new(HarnessAuthority, gate, vec![scope()], 1, 1);

    let (mut compiler, input_event, staging, worker_lease, work_id) =
        compile_fixture(&directory, authority, vec![scope()]);

    let result = compiler.compile(
        input_event,
        staging,
        worker_lease,
        GENERATION,
        &work_id,
        &producer_identity(),
    );

    assert_eq!(
        result,
        Err(CompilerError::PublicationSuppressed),
        "a namespace with an authoritative D/I fence must be rejected by the real compile publication gate"
    );

    assert_ne!(
        result,
        Err(CompilerError::AdmissionLedgerFailure),
        "an authoritative suppression must not be misclassified as an admission-store failure"
    );

    assert_ne!(
        result,
        Err(CompilerError::MissingProducerAdmission),
        "an authoritative suppression must not be misclassified as missing producer admission"
    );

    assert_eq!(
        compiler
            .admission
            .publication_receipt_count()
            .expect("count publication receipts"),
        0,
        "a suppressed compile must not create a publication receipt"
    );

    drop(compiler);
    drop(fence);
    remove_sqlite_files(&fence_path);
    remove_sqlite_files(&directory.file("admission.sqlite"));
}

#[test]
fn unfenced_namespace_publishes_and_persists_visible_receipt() {
    let directory = TestDir::new("unfenced");
    let fence_path = directory.file("authoritative-fence.sqlite");

    let fence =
        AuthoritativeForgetFence::open(&fence_path).expect("create empty authoritative fence");
    assert_eq!(
        fence
            .projection_for(NAMESPACE)
            .expect("read namespace projection"),
        None,
        "the positive control requires an existing fence database without a namespace projection"
    );

    let gate = AuthoritativeCompilerFenceGate::from_fence(
        AuthoritativeForgetFence::open(&fence_path).expect("open compiler fence gate"),
    );

    let authority =
        AuthoritativeFencePublicationAuthority::new(HarnessAuthority, gate, vec![scope()], 0, 0);

    let (mut compiler, input_event, staging, worker_lease, work_id) =
        compile_fixture(&directory, authority, vec![scope()]);

    let result = compiler.compile(
        input_event,
        staging,
        worker_lease,
        GENERATION,
        &work_id,
        &producer_identity(),
    );

    let published = result.expect(
        "an unfenced namespace with a complete harness proof must reach normal publication",
    );

    assert_eq!(
        published.disposition,
        PublicationDisposition::Published,
        "the unfenced positive control must reach PublicationDisposition::Published"
    );

    assert_eq!(
        published.derivative.visibility,
        Visibility::Visible,
        "successful publication must transition the derivative to visible"
    );

    assert_eq!(
        compiler
            .admission
            .publication_receipt_count()
            .expect("count publication receipts"),
        1,
        "successful publication must persist exactly one publication receipt"
    );

    let receipt = compiler
        .admission
        .publication_receipt(&oid("compiler-publication:publication-1"))
        .expect("read persisted publication receipt");

    assert!(
        receipt.visible,
        "the persisted publication receipt must record visible=true"
    );

    drop(compiler);
    drop(fence);
    remove_sqlite_files(&fence_path);
    remove_sqlite_files(&directory.file("admission.sqlite"));
}

#[test]
fn fence_installed_during_proof_suppresses_publication() {
    let directory = TestDir::new("race");
    let fence_path = directory.file("authoritative-fence.sqlite");

    let fence =
        AuthoritativeForgetFence::open(&fence_path).expect("create empty authoritative fence");
    assert_eq!(
        fence
            .projection_for(NAMESPACE)
            .expect("read initial namespace projection"),
        None,
        "the race must begin before the namespace projection exists"
    );

    // The observed watermark is deliberately 1/1. Before installation,
    // no projection exists; after installation, the projection is current.
    // This makes the second observation distinguish suppression from stale
    // observer state.
    let gate = AuthoritativeCompilerFenceGate::from_fence(
        AuthoritativeForgetFence::open(&fence_path).expect("open compiler fence gate"),
    );

    let authority = AuthoritativeFencePublicationAuthority::new(
        RaceAuthority {
            fence_path: fence_path.clone(),
            projection: projection(),
        },
        gate,
        vec![scope()],
        1,
        1,
    );

    let (mut compiler, input_event, staging, worker_lease, work_id) =
        compile_fixture(&directory, authority, vec![scope()]);

    let result = compiler.compile(
        input_event,
        staging,
        worker_lease,
        GENERATION,
        &work_id,
        &producer_identity(),
    );

    assert_eq!(
        result,
        Err(CompilerError::PublicationSuppressed),
        "the post-proof authoritative fence observation must suppress publication when D installs the projection during obtain_proof"
    );

    assert_eq!(
        compiler
            .admission
            .publication_receipt_count()
            .expect("count publication receipts"),
        0,
        "the TOCTOU race must fail closed before a publication receipt is written"
    );

    assert!(
        fence
            .is_namespace_fenced(NAMESPACE)
            .expect("verify race installed the authoritative projection"),
        "RaceAuthority must have installed the D/I projection during obtain_proof"
    );

    drop(compiler);
    drop(fence);
    remove_sqlite_files(&fence_path);
    remove_sqlite_files(&directory.file("admission.sqlite"));
}
