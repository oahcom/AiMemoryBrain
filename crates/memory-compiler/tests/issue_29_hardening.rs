//! Fail-closed hardening tests for Issue #29 (`crates/memory-compiler`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use memory_compiler::admission::{
    AdmissionError, AdmissionLedger, DependencyRegistrationRequest, ProducerRegistrationRequest,
    PublicationGateRequest,
};
use memory_compiler::authoritative_fence::{
    AuthoritativeCompilerFenceError, AuthoritativeCompilerFenceGate,
};
use memory_compiler::evidence::{
    AttachmentDecision, EvidenceRegistry, EvidenceRejection, RegistrationOutcome,
};
use memory_compiler::pipeline::{
    deduplicate, invalidate_superseded, trim_to_budget, CompilableCandidate, PipelineError,
};
use memory_compiler::publication_authority::{
    AdmissionPublicationAuthority, ParticipantAdmissionPort, VisibilityAuthorizationPort,
};
use memory_compiler::{
    decide_producer_admission, validate_closed_world_producer_class, AcceptedEvent,
    AdmissionVerdict, CompilerError, ExecutionState, ExtractionStage, Identity, IngestionStage,
    MemoryCompiler, NormalizationStage, ProducerAdmissionInput, ProducerRegistration,
    ProducerRegistrationHighWater, ProducerWorkItemId, PublicationAuthority, PublicationProof,
    SignatureStatus, StageExecution, StageName, StagedDerivative, StagingInput, StagingStage,
    Visibility, WorkerLease, WriteOrderStatus,
};
use memory_context::{ContextBudget, ContextCandidate, ContextTier};
use memory_domain::{
    ActorRef, CanonicalCommitRef, EventRef, Evidence, EvidenceAvailability, EvidenceExtension,
    EvidenceKind, EvidenceRef, EvidenceRole, EvidenceSourceRef, MemoryLifecycle, OpaqueId,
    ScopeKind, ScopeRef, TaintSet,
};
use memory_event_store::admission::{
    AdmissionLedgerPort, AdmissionPortError, AdmissionTx, AttestationRow, AuthorizationDecisionRow,
    CanonicalCommitRow, DependencyEdgeRow, MetaRow, ProducerWorkRow, PublicationRow,
};
use memory_event_store::publication_fence::{
    FenceLookupError, FenceProjection, PublicationFencePort,
};
use memory_event_store::testing::InMemoryAdmissionLedger;
use memory_storage_sqlite::SqliteMemoryStorage;
use sha2::{Digest, Sha256};

fn oid(v: &str) -> OpaqueId {
    OpaqueId::new(v).expect("valid opaque id")
}

fn identity(v: &str) -> Identity {
    Identity::new(v).expect("valid identity")
}

fn scope(id: &str, ns: &str) -> ScopeRef {
    ScopeRef {
        scope_id: oid(id),
        scope_kind: ScopeKind::User,
        namespace_key: ns.to_owned(),
    }
}

fn digest_of(payload: &str) -> String {
    format!("sha256:{:x}", Sha256::digest(payload.as_bytes()))
}

struct CandidateSpec<'a> {
    entry_id: &'a str,
    identity_key: &'a str,
    revision: u64,
    content_hash: &'a str,
    content: &'a str,
    scope_ref: ScopeRef,
    taint: TaintSet,
    required: bool,
}

fn candidate_in_scope(spec: CandidateSpec<'_>) -> CompilableCandidate {
    let ctx = ContextCandidate {
        entry_id: oid(spec.entry_id),
        memory_id: oid(&format!("mem-{}", spec.entry_id)),
        memory_version_id: oid(&format!("ver-{}", spec.entry_id)),
        memory_lifecycle: MemoryLifecycle::Active,
        scope_refs: vec![spec.scope_ref],
        tier: ContextTier::P0,
        priority: 10,
        activation_reason: "test".to_owned(),
        rendered_content: spec.content.to_owned(),
        source_refs: vec![oid("src-1")],
        evidence_refs: vec![],
        epistemic_qualifiers: vec![],
        content_hash: spec.content_hash.to_owned(),
        taint: spec.taint,
    };
    CompilableCandidate::new(ctx, spec.identity_key, spec.revision, spec.required)
        .expect("valid candidate")
}

// ---------------------------------------------------------------------------
// 1. Producer admission ordering & closed-world class checks
// ---------------------------------------------------------------------------

#[test]
fn producer_admission_rejects_noncanonical_counter_before_high_water_and_cutoff() {
    let base = ProducerAdmissionInput {
        registration: Some(ProducerRegistration {
            owner: "owner-a".into(),
            namespace: "ns-a".into(),
            high_water: ProducerRegistrationHighWater(100),
            cutoff: Some(10),
        }),
        requested_owner: "owner-a".into(),
        requested_namespace: "ns-a".into(),
        counter: "0101".into(),
        requested_unique_key: "key-a".into(),
        established_unique_key: Some("key-a".into()),
        snapshot_complete: true,
        signature: SignatureStatus::Accepted,
        write_order: WriteOrderStatus::Established,
    };
    assert_eq!(
        decide_producer_admission(&base),
        AdmissionVerdict::Invalid {
            reason: "counter is not canonical unsigned decimal"
        }
    );

    let mut below_cutoff = base;
    below_cutoff.counter = "05".into();
    assert_eq!(
        decide_producer_admission(&below_cutoff),
        AdmissionVerdict::Invalid {
            reason: "counter is not canonical unsigned decimal"
        }
    );
}

#[test]
fn compile_rejects_unadmitted_closed_world_producer_class() {
    assert_eq!(
        validate_closed_world_producer_class("compiler"),
        AdmissionVerdict::Valid
    );
    assert!(matches!(
        validate_closed_world_producer_class("rogue-plugin"),
        AdmissionVerdict::Invalid { .. }
    ));

    let mut ledger = AdmissionLedger::new(InMemoryAdmissionLedger::new());
    let principal = oid("producer-1");
    let work_id = oid("work-rogue");
    ledger.register_producer(&principal, "reg-digest").unwrap();
    ledger
        .register_producer_work(ProducerRegistrationRequest {
            producer_work_item_id: work_id.clone(),
            producer_class: "rogue-plugin".into(),
            producer_identity: principal.clone(),
            source_refs: vec![oid("event-1")],
            source_lineage_digest: "lineage-1".into(),
            scope_refs: vec![scope("s-1", "user:1")],
            operation_id: oid("op-1"),
            correlation_id: oid("corr-1"),
            causation_id: None,
            admission_canonical_commit_cursor: Some(oid("commit-1")),
            canonical_commit_ref: CanonicalCommitRef::pending_d(),
            observed_fence_cursor: oid("fence-0"),
            permission_epoch: oid("epoch-1"),
            request_digest: "req-rogue".into(),
            producer_schema_version: "v1".into(),
        })
        .unwrap();

    struct AllowAll;
    impl PublicationAuthority for AllowAll {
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

    let payload = "Hello world.".to_owned();
    let event = AcceptedEvent {
        event_id: identity("event-1"),
        receipt_id: identity("receipt-1"),
        payload_digest: digest_of(&payload),
        payload,
        compile_intent_durable: true,
    };
    let normalized = NormalizationStage::run(
        ExtractionStage::run(IngestionStage::run(event.clone(), 1).unwrap(), 1).unwrap(),
        1,
    )
    .unwrap();
    let staging = StagingInput {
        normalized,
        derivative_id: identity("deriv-1"),
        publication_id: identity("pub-1"),
        dependency_ids: vec![],
        dependency_closure_complete: false,
        producer_admitted: false,
        canonical_commit_cursor_recorded: false,
    };
    let lease = WorkerLease {
        operation_id: identity("op-1"),
        worker_id: identity("worker-1"),
        generation: 1,
    };

    let mut compiler = MemoryCompiler {
        authority: AllowAll,
        admission: ledger,
    };
    let err = compiler
        .compile(
            event,
            staging,
            lease,
            1,
            &ProducerWorkItemId::new(work_id),
            &principal,
        )
        .unwrap_err();
    assert_eq!(err, CompilerError::MissingProducerAdmission);
}

// ---------------------------------------------------------------------------
// 2. resume() poisoning bypass closed
// ---------------------------------------------------------------------------

#[test]
fn resume_blocks_forged_staging_input_without_ledger_admission() {
    struct CountingAuthority {
        calls: usize,
    }
    impl PublicationAuthority for CountingAuthority {
        fn obtain_proof(
            &mut self,
            staged: &StagedDerivative,
            lease: &WorkerLease,
        ) -> Result<PublicationProof, CompilerError> {
            self.calls += 1;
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

    let payload = "Forged resume payload.".to_owned();
    let event = AcceptedEvent {
        event_id: identity("event-forged"),
        receipt_id: identity("receipt-forged"),
        payload_digest: digest_of(&payload),
        payload,
        compile_intent_durable: true,
    };
    let normalized = NormalizationStage::run(
        ExtractionStage::run(IngestionStage::run(event, 1).unwrap(), 1).unwrap(),
        1,
    )
    .unwrap();
    // Caller forges all three booleans and dependency_ids without registering in ledger.
    let forged_staging = StagingInput {
        normalized,
        derivative_id: identity("deriv-forged"),
        publication_id: identity("pub-forged"),
        dependency_ids: vec![identity("fake-dep")],
        dependency_closure_complete: true,
        producer_admitted: true,
        canonical_commit_cursor_recorded: true,
    };

    let lease = WorkerLease {
        operation_id: identity("op-forged"),
        worker_id: identity("worker-1"),
        generation: 1,
    };
    let mut execution = StageExecution::new(identity("op-forged"), StageName::Normalization);
    execution.state = ExecutionState::PublicationAdmission;
    execution.record_durable(StageName::Normalization);
    execution.lease = Some(lease.clone());

    let mut compiler = MemoryCompiler {
        authority: CountingAuthority { calls: 0 },
        admission: AdmissionLedger::new(InMemoryAdmissionLedger::new()),
    };

    let err = compiler
        .resume(
            &execution,
            forged_staging.clone(),
            lease.clone(),
            1,
            &ProducerWorkItemId::new(oid("work-forged")),
            &oid("attacker"),
        )
        .unwrap_err();
    assert_eq!(err, CompilerError::MissingProducerAdmission);
    assert_eq!(compiler.authority.calls, 0);

    // Pre-normalization durable stages must also be rejected.
    execution.last_durable_stage = None;
    assert_eq!(
        compiler.resume(
            &execution,
            forged_staging.clone(),
            lease.clone(),
            1,
            &ProducerWorkItemId::new(oid("work-forged")),
            &oid("attacker"),
        ),
        Err(CompilerError::IllegalStateTransition)
    );
    execution.last_durable_stage = Some(StageName::Extraction);
    assert_eq!(
        compiler.resume(
            &execution,
            forged_staging,
            lease,
            1,
            &ProducerWorkItemId::new(oid("work-forged")),
            &oid("attacker"),
        ),
        Err(CompilerError::IllegalStateTransition)
    );
}

// ---------------------------------------------------------------------------
// 3. No fence-reread laundering & no pre-publication visibility flip
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SharedLedger(Arc<Mutex<InMemoryAdmissionLedger>>);

impl AdmissionLedgerPort for SharedLedger {
    fn initialize(&mut self) -> Result<(), AdmissionPortError> {
        self.0.lock().unwrap().initialize()
    }
    fn is_producer_registered(&self, producer_id: &str) -> Result<bool, AdmissionPortError> {
        self.0.lock().unwrap().is_producer_registered(producer_id)
    }
    fn insert_producer(
        &mut self,
        producer_id: &str,
        registered_at: &str,
        registry_digest: &str,
    ) -> Result<(), AdmissionPortError> {
        self.0
            .lock()
            .unwrap()
            .insert_producer(producer_id, registered_at, registry_digest)
    }
    fn producer_work(
        &self,
        work_item_id: &str,
    ) -> Result<Option<ProducerWorkRow>, AdmissionPortError> {
        self.0.lock().unwrap().producer_work(work_item_id)
    }
    fn producer_work_exists(&self, work_item_id: &str) -> Result<bool, AdmissionPortError> {
        self.0.lock().unwrap().producer_work_exists(work_item_id)
    }
    fn dependency_edges_for_artifact(
        &self,
        artifact_ref: &str,
        artifact_version: &str,
    ) -> Result<Vec<DependencyEdgeRow>, AdmissionPortError> {
        self.0
            .lock()
            .unwrap()
            .dependency_edges_for_artifact(artifact_ref, artifact_version)
    }
    fn meta(&self) -> Result<MetaRow, AdmissionPortError> {
        self.0.lock().unwrap().meta()
    }
    fn is_artifact_visible(
        &self,
        artifact_ref: &str,
        artifact_version: &str,
    ) -> Result<bool, AdmissionPortError> {
        self.0
            .lock()
            .unwrap()
            .is_artifact_visible(artifact_ref, artifact_version)
    }
    fn publication_by_id(
        &self,
        operation_id: &str,
    ) -> Result<Option<PublicationRow>, AdmissionPortError> {
        self.0.lock().unwrap().publication_by_id(operation_id)
    }
    fn publication_receipt_count(&self) -> Result<u64, AdmissionPortError> {
        self.0.lock().unwrap().publication_receipt_count()
    }
    fn producer_ledger_count(&self) -> Result<u64, AdmissionPortError> {
        self.0.lock().unwrap().producer_ledger_count()
    }
    fn dependency_ledger_count(&self) -> Result<u64, AdmissionPortError> {
        self.0.lock().unwrap().dependency_ledger_count()
    }
    fn canonical_commit(
        &self,
        commit_id: &str,
    ) -> Result<Option<CanonicalCommitRow>, AdmissionPortError> {
        self.0.lock().unwrap().canonical_commit(commit_id)
    }
    fn authorization_decision(
        &self,
        decision_id: &str,
    ) -> Result<Option<AuthorizationDecisionRow>, AdmissionPortError> {
        self.0.lock().unwrap().authorization_decision(decision_id)
    }
    fn attestation(
        &self,
        attestation_id: &str,
    ) -> Result<Option<AttestationRow>, AdmissionPortError> {
        self.0.lock().unwrap().attestation(attestation_id)
    }
    fn with_immediate_tx<T, E, F>(&mut self, body: F) -> Result<T, E>
    where
        E: From<AdmissionPortError>,
        F: FnOnce(&mut dyn AdmissionTx) -> Result<T, E>,
    {
        self.0.lock().unwrap().with_immediate_tx(body)
    }
}

#[test]
fn mid_compile_fence_install_is_not_laundered_by_reread() {
    let shared = SharedLedger(Arc::new(Mutex::new(InMemoryAdmissionLedger::new())));
    let mut ledger = AdmissionLedger::new(shared.clone());
    let principal = oid("producer-fence");
    let work_id = oid("work-fence");
    let sc = scope("s-1", "user:fence");

    ledger.register_producer(&principal, "reg-digest").unwrap();
    ledger
        .register_producer_work(ProducerRegistrationRequest {
            producer_work_item_id: work_id.clone(),
            producer_class: "compiler".into(),
            producer_identity: principal.clone(),
            source_refs: vec![oid("event-fence")],
            source_lineage_digest: "lineage-fence".into(),
            scope_refs: vec![sc.clone()],
            operation_id: oid("op-fence"),
            correlation_id: oid("corr-fence"),
            causation_id: None,
            admission_canonical_commit_cursor: Some(oid("commit-fence")),
            canonical_commit_ref: CanonicalCommitRef::pending_d(),
            observed_fence_cursor: oid("fence-0"),
            permission_epoch: oid("epoch-1"),
            request_digest: "req-fence".into(),
            producer_schema_version: "v1".into(),
        })
        .unwrap();
    ledger
        .register_dependency(DependencyRegistrationRequest {
            dependency_registration_id: oid("dep-fence-1"),
            artifact_ref: oid("deriv-fence"),
            artifact_version: oid("pub-fence"),
            producer_work_item_id: work_id.clone(),
            derivation_run_id: oid("run-fence"),
            source_ref: oid("event-fence"),
            source_version: None,
            provenance_ref: oid("prov-fence"),
            scope_refs: vec![sc],
            lineage_digest: "lineage-fence".into(),
            required_dependency_count: 1,
            request_digest: "dep-digest-fence".into(),
        })
        .unwrap();

    // Authority installs a forget fence mid-compile during obtain_proof.
    struct MidCompileFenceInstaller {
        shared: SharedLedger,
    }
    impl PublicationAuthority for MidCompileFenceInstaller {
        fn obtain_proof(
            &mut self,
            staged: &StagedDerivative,
            lease: &WorkerLease,
        ) -> Result<PublicationProof, CompilerError> {
            assert_eq!(
                staged.visibility,
                Visibility::Hidden,
                "staged derivative must remain Hidden during authority check"
            );
            let mut concurrent_ledger = AdmissionLedger::new(self.shared.clone());
            let obs = concurrent_ledger.observe_fence().unwrap();
            concurrent_ledger
                .install_fence(obs.protocol_sequence)
                .unwrap();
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

    let payload = "Concurrent fence test.".to_owned();
    let event = AcceptedEvent {
        event_id: identity("event-fence"),
        receipt_id: identity("receipt-fence"),
        payload_digest: digest_of(&payload),
        payload,
        compile_intent_durable: true,
    };
    let normalized = NormalizationStage::run(
        ExtractionStage::run(IngestionStage::run(event.clone(), 1).unwrap(), 1).unwrap(),
        1,
    )
    .unwrap();
    let staging = StagingInput {
        normalized,
        derivative_id: identity("deriv-fence"),
        publication_id: identity("pub-fence"),
        dependency_ids: vec![],
        dependency_closure_complete: false,
        producer_admitted: false,
        canonical_commit_cursor_recorded: false,
    };
    let lease = WorkerLease {
        operation_id: identity("op-fence"),
        worker_id: identity("worker-1"),
        generation: 1,
    };

    let mut compiler = MemoryCompiler {
        authority: MidCompileFenceInstaller {
            shared: shared.clone(),
        },
        admission: ledger,
    };
    let err = compiler
        .compile(
            event,
            staging,
            lease,
            1,
            &ProducerWorkItemId::new(work_id),
            &principal,
        )
        .unwrap_err();
    assert_eq!(err, CompilerError::AdmissionLedgerFailure);
    assert_eq!(compiler.admission.publication_receipt_count().unwrap(), 0);
    assert!(!compiler
        .admission
        .is_artifact_visible(&oid("deriv-fence"), &oid("pub-fence"))
        .unwrap());
}

#[test]
fn dependency_closure_digest_is_injective_against_pipe_collision() {
    let payload = "Injective digest check.".to_owned();
    let event = AcceptedEvent {
        event_id: identity("ev-1"),
        receipt_id: identity("rc-1"),
        payload_digest: digest_of(&payload),
        payload,
        compile_intent_durable: true,
    };
    let normalized = NormalizationStage::run(
        ExtractionStage::run(IngestionStage::run(event, 1).unwrap(), 1).unwrap(),
        1,
    )
    .unwrap();

    let staged_a = StagingStage::run(
        StagingInput {
            normalized: normalized.clone(),
            derivative_id: identity("d-1"),
            publication_id: identity("p-1"),
            dependency_ids: vec![identity("a|b"), identity("c")],
            dependency_closure_complete: true,
            producer_admitted: true,
            canonical_commit_cursor_recorded: true,
        },
        1,
    )
    .unwrap();

    let staged_b = StagingStage::run(
        StagingInput {
            normalized,
            derivative_id: identity("d-1"),
            publication_id: identity("p-1"),
            dependency_ids: vec![identity("a"), identity("b|c")],
            dependency_closure_complete: true,
            producer_admitted: true,
            canonical_commit_cursor_recorded: true,
        },
        1,
    )
    .unwrap();

    assert_ne!(
        staged_a.dependency_closure_digest,
        staged_b.dependency_closure_digest
    );
}

// ---------------------------------------------------------------------------
// 4. Cross-tenant isolation & I-12 taint preservation in pipeline.rs
// ---------------------------------------------------------------------------

#[test]
fn deduplicate_isolates_tenants_and_preserves_taint_and_required_within_same_scope() {
    let tenant_a = scope("tenant-a", "user:tenant-a");
    let tenant_b = scope("tenant-b", "user:tenant-b");

    // Cross-tenant identical content_hash: tenant-b is tainted, tenant-a is clean.
    // Must NOT merge or leak taint across tenants.
    let clean_a = candidate_in_scope(CandidateSpec {
        entry_id: "e-1",
        identity_key: "fact:shared",
        revision: 1,
        content_hash: "same-hash",
        content: "shared text",
        scope_ref: tenant_a.clone(),
        taint: TaintSet::clean(),
        required: false,
    });
    let tainted_b = candidate_in_scope(CandidateSpec {
        entry_id: "e-2",
        identity_key: "fact:shared",
        revision: 1,
        content_hash: "same-hash",
        content: "shared text",
        scope_ref: tenant_b,
        taint: TaintSet::untrusted_source(),
        required: true,
    });

    let (retained, dropped) = deduplicate(vec![clean_a.clone(), tainted_b]).unwrap();
    assert_eq!(retained.len(), 2);
    assert!(dropped.is_empty());
    let ret_a = retained
        .iter()
        .find(|c| c.candidate.entry_id == oid("e-1"))
        .unwrap();
    assert!(!ret_a.candidate.taint.is_tainted());
    assert!(!ret_a.required);

    // Same-scope duplicate: non-winner is tainted + required -> winner MUST inherit both.
    let tainted_same_scope = candidate_in_scope(CandidateSpec {
        entry_id: "e-3",
        identity_key: "fact:other",
        revision: 1,
        content_hash: "same-hash",
        content: "shared text",
        scope_ref: tenant_a,
        taint: TaintSet::untrusted_source(),
        required: true,
    });
    let (retained_same, dropped_same) = deduplicate(vec![clean_a, tainted_same_scope]).unwrap();
    assert_eq!(retained_same.len(), 1);
    assert_eq!(dropped_same.len(), 1);
    assert!(retained_same[0].candidate.taint.is_tainted());
    assert!(retained_same[0].required);
}

#[test]
fn invalidate_superseded_isolates_tenants_and_blocks_tainted_overwrite_of_clean() {
    let tenant_a = scope("tenant-a", "user:tenant-a");
    let tenant_b = scope("tenant-b", "user:tenant-b");

    // Cross-tenant higher revision must NOT supersede tenant-a.
    let a_v1 = candidate_in_scope(CandidateSpec {
        entry_id: "e-1",
        identity_key: "fact:pref",
        revision: 1,
        content_hash: "hash-a1",
        content: "clean-a",
        scope_ref: tenant_a.clone(),
        taint: TaintSet::clean(),
        required: false,
    });
    let b_v5 = candidate_in_scope(CandidateSpec {
        entry_id: "e-2",
        identity_key: "fact:pref",
        revision: 5,
        content_hash: "hash-b5",
        content: "tainted-b",
        scope_ref: tenant_b,
        taint: TaintSet::untrusted_source(),
        required: false,
    });
    let (retained, invalidated) = invalidate_superseded(vec![a_v1.clone(), b_v5]).unwrap();
    assert_eq!(retained.len(), 2);
    assert!(invalidated.is_empty());

    // Same-scope tainted higher revision MUST NOT supersede clean lower revision.
    let a_v2_tainted = candidate_in_scope(CandidateSpec {
        entry_id: "e-3",
        identity_key: "fact:pref",
        revision: 2,
        content_hash: "hash-a2",
        content: "poisoned",
        scope_ref: tenant_a,
        taint: TaintSet::untrusted_source(),
        required: false,
    });
    let err = invalidate_superseded(vec![a_v1, a_v2_tainted]).unwrap_err();
    assert_eq!(
        err,
        PipelineError::TaintedSupersessionBlocked {
            identity_key: "fact:pref".to_owned(),
            clean_entry_id: oid("e-1"),
            tainted_entry_id: oid("e-3"),
        }
    );
}

#[test]
fn trim_to_budget_rejects_tainted_required_candidate() {
    let tainted_req = candidate_in_scope(CandidateSpec {
        entry_id: "e-tainted",
        identity_key: "fact:tainted",
        revision: 1,
        content_hash: "hash-t",
        content: "untrusted",
        scope_ref: scope("s-1", "user:1"),
        taint: TaintSet::untrusted_source(),
        required: true,
    });
    let budget = ContextBudget {
        max_entries: 4,
        max_rendered_bytes: 1024,
    };
    let err = trim_to_budget(&budget, vec![tainted_req]).unwrap_err();
    assert_eq!(
        err,
        PipelineError::TaintedRequiredCandidate {
            entry_id: oid("e-tainted"),
        }
    );
}

// ---------------------------------------------------------------------------
// 5. Multi-scope authoritative fence does not early-return past stale scope
// ---------------------------------------------------------------------------

struct MapFencePort(BTreeMap<String, FenceProjection>);

impl PublicationFencePort for MapFencePort {
    fn fence_projection(
        &self,
        namespace_key: &str,
    ) -> Result<Option<FenceProjection>, FenceLookupError> {
        Ok(self.0.get(namespace_key).cloned())
    }
}

#[test]
fn multi_scope_fence_does_not_mask_stale_watermark_on_later_scope() {
    let mut projections = BTreeMap::new();
    projections.insert(
        "user:scope-1".to_owned(),
        FenceProjection {
            d_fence_generation: 1,
            i_permission_epoch: 1,
        },
    );
    projections.insert(
        "user:scope-2".to_owned(),
        FenceProjection {
            d_fence_generation: 3,
            i_permission_epoch: 2,
        },
    );
    let gate = AuthoritativeCompilerFenceGate::from_fence(MapFencePort(projections));
    let scopes = vec![scope("s-1", "user:scope-1"), scope("s-2", "user:scope-2")];

    // Caller observed (1, 1): scope-1 is current & fenced, but scope-2 is STALE!
    // Must return Err(StaleObservedWatermark), never mask it with Ok(Suppressed) on scope-1.
    let err = gate
        .evaluate_scopes(&scopes, 1, 1)
        .expect_err("stale watermark on second scope must not be masked");
    assert!(matches!(
        err,
        AuthoritativeCompilerFenceError::StaleObservedWatermark {
            observed_d_fence_generation: 1,
            authoritative_d_fence_generation: 3,
            observed_i_permission_epoch: 1,
            authoritative_i_permission_epoch: 2,
        }
    ));
}

// ---------------------------------------------------------------------------
// 6. Work-item bound dependencies & authority ports
// ---------------------------------------------------------------------------

#[test]
fn dependencies_complete_for_work_item_rejects_foreign_work_item() {
    let mut ledger = AdmissionLedger::new(InMemoryAdmissionLedger::new());
    let principal = oid("prod-1");
    let work_a = oid("work-a");
    let work_b = oid("work-b");
    let sc = scope("s-1", "user:1");

    ledger.register_producer(&principal, "reg").unwrap();
    for (w, req_d) in [(&work_a, "req-a"), (&work_b, "req-b")] {
        ledger
            .register_producer_work(ProducerRegistrationRequest {
                producer_work_item_id: w.clone(),
                producer_class: "compiler".into(),
                producer_identity: principal.clone(),
                source_refs: vec![oid("ev-1")],
                source_lineage_digest: "lin".into(),
                scope_refs: vec![sc.clone()],
                operation_id: oid("op-1"),
                correlation_id: oid("corr-1"),
                causation_id: None,
                admission_canonical_commit_cursor: Some(oid("c-1")),
                canonical_commit_ref: CanonicalCommitRef::pending_d(),
                observed_fence_cursor: oid("f-0"),
                permission_epoch: oid("e-1"),
                request_digest: req_d.into(),
                producer_schema_version: "v1".into(),
            })
            .unwrap();
    }
    ledger
        .register_dependency(DependencyRegistrationRequest {
            dependency_registration_id: oid("dep-foreign"),
            artifact_ref: oid("art-1"),
            artifact_version: oid("ver-1"),
            producer_work_item_id: work_a.clone(),
            derivation_run_id: oid("run-1"),
            source_ref: oid("ev-1"),
            source_version: None,
            provenance_ref: oid("prov-1"),
            scope_refs: vec![sc],
            lineage_digest: "lin".into(),
            required_dependency_count: 1,
            request_digest: "dep-d".into(),
        })
        .unwrap();

    assert!(ledger
        .dependencies_complete_for_work_item(&oid("art-1"), &oid("ver-1"), &work_a)
        .unwrap());
    assert!(!ledger
        .dependencies_complete_for_work_item(&oid("art-1"), &oid("ver-1"), &work_b)
        .unwrap());
    assert!(matches!(
        ledger.dependency_entries_for(&oid("art-1"), &oid("ver-1"), &work_b),
        Err(AdmissionError::ReceiptMismatch)
    ));
}

#[test]
fn publication_authority_wires_participant_and_visibility_ports_fail_closed() {
    struct StaticPorts {
        participant: Result<bool, CompilerError>,
        visibility: Result<bool, CompilerError>,
    }
    impl ParticipantAdmissionPort for StaticPorts {
        fn is_participant_admitted(
            &self,
            _producer_identity: &OpaqueId,
            _scope_refs: &[ScopeRef],
        ) -> Result<bool, CompilerError> {
            self.participant.clone()
        }
    }
    impl VisibilityAuthorizationPort for StaticPorts {
        fn is_protected_visibility_authorized(
            &self,
            _artifact_ref: &OpaqueId,
            _artifact_version: &OpaqueId,
            _scope_refs: &[ScopeRef],
        ) -> Result<bool, CompilerError> {
            self.visibility.clone()
        }
    }

    let mut ledger = AdmissionLedger::new(InMemoryAdmissionLedger::new());
    let principal = oid("prod-ports");
    let work_id = oid("work-ports");
    let sc = scope("s-1", "user:ports");
    ledger.register_producer(&principal, "reg").unwrap();
    ledger
        .register_producer_work(ProducerRegistrationRequest {
            producer_work_item_id: work_id.clone(),
            producer_class: "compiler".into(),
            producer_identity: principal.clone(),
            source_refs: vec![oid("ev-ports")],
            source_lineage_digest: "lin".into(),
            scope_refs: vec![sc.clone()],
            operation_id: oid("op-ports"),
            correlation_id: oid("corr-ports"),
            causation_id: None,
            admission_canonical_commit_cursor: Some(oid("c-ports")),
            canonical_commit_ref: CanonicalCommitRef::pending_d(),
            observed_fence_cursor: oid("f-0"),
            permission_epoch: oid("e-1"),
            request_digest: "req-ports".into(),
            producer_schema_version: "v1".into(),
        })
        .unwrap();
    ledger
        .register_dependency(DependencyRegistrationRequest {
            dependency_registration_id: oid("dep-ports"),
            artifact_ref: oid("art-ports"),
            artifact_version: oid("ver-ports"),
            producer_work_item_id: work_id.clone(),
            derivation_run_id: oid("run-ports"),
            source_ref: oid("ev-ports"),
            source_version: None,
            provenance_ref: oid("prov-ports"),
            scope_refs: vec![sc],
            lineage_digest: "lin".into(),
            required_dependency_count: 1,
            request_digest: "dep-d".into(),
        })
        .unwrap();

    let storage = SqliteMemoryStorage::in_memory().unwrap();
    let payload = "Port wiring test.".to_owned();
    let event = AcceptedEvent {
        event_id: identity("ev-ports"),
        receipt_id: identity("rc-ports"),
        payload_digest: digest_of(&payload),
        payload,
        compile_intent_durable: true,
    };
    let normalized = NormalizationStage::run(
        ExtractionStage::run(IngestionStage::run(event, 1).unwrap(), 1).unwrap(),
        1,
    )
    .unwrap();
    let staged = StagingStage::run(
        StagingInput {
            normalized,
            derivative_id: identity("art-ports"),
            publication_id: identity("ver-ports"),
            dependency_ids: vec![identity("ev-ports")],
            dependency_closure_complete: true,
            producer_admitted: true,
            canonical_commit_cursor_recorded: true,
        },
        1,
    )
    .unwrap();
    let lease = WorkerLease {
        operation_id: identity("op-ports"),
        worker_id: identity("w-1"),
        generation: 1,
    };

    let allow_ports = StaticPorts {
        participant: Ok(true),
        visibility: Ok(true),
    };
    let mut auth = AdmissionPublicationAuthority::new(
        ledger,
        &storage,
        ProducerWorkItemId::new(work_id),
        principal,
    )
    .with_authority_ports(&allow_ports, &allow_ports);

    let proof = auth.obtain_proof(&staged, &lease).unwrap();
    assert!(proof.publication_participant_admitted);
    assert!(proof.protected_visibility_authorized);
}

// ---------------------------------------------------------------------------
// 7. Monotonic Forgotten evidence & epoch/fence attachment checks
// ---------------------------------------------------------------------------

#[test]
fn evidence_mark_forgotten_is_irreversible_and_authority_checks_epoch_and_fence() {
    let sc = scope("s-ev", "user:ev");
    let ev = Evidence {
        evidence_id: oid("ev-forget-1"),
        source_ref: oid("src-1"),
        role: EvidenceRole::Supports,
        scope_refs: vec![sc.clone()],
        recorded_at: "2026-01-01T00:00:00Z".into(),
    };
    let ext_available = EvidenceExtension {
        evidence_ref: EvidenceRef::new("ev-forget-1").unwrap(),
        kind: EvidenceKind::Document,
        source_ref: EvidenceSourceRef::Event(EventRef::new("src-ev-forget-1").unwrap()),
        locator: Some("page=1".into()),
        observed_at: None,
        collector: ActorRef {
            actor_id: oid("collector-1"),
        },
        integrity_digest: Some("a".repeat(64)),
        source_reliability_ref: None,
        availability: EvidenceAvailability::Available,
    };

    let mut reg = EvidenceRegistry::new();
    assert_eq!(
        reg.register_evidence(ev.clone(), ext_available.clone()),
        RegistrationOutcome::Registered
    );

    // Fresh epoch & unfenced -> Attach.
    assert_eq!(
        reg.attachment_decision_with_authority(
            &oid("ev-forget-1"),
            std::slice::from_ref(&sc),
            5,
            5,
            false
        ),
        AttachmentDecision::Attach
    );
    // Stale permission epoch -> Defer.
    assert!(matches!(
        reg.attachment_decision_with_authority(
            &oid("ev-forget-1"),
            std::slice::from_ref(&sc),
            4,
            5,
            false
        ),
        AttachmentDecision::Defer { .. }
    ));
    // Active forget fence -> Defer.
    assert!(matches!(
        reg.attachment_decision_with_authority(
            &oid("ev-forget-1"),
            std::slice::from_ref(&sc),
            5,
            5,
            true
        ),
        AttachmentDecision::Defer { .. }
    ));

    // Monotonic transition to Forgotten.
    assert!(reg.mark_forgotten(&oid("ev-forget-1")));
    assert!(matches!(
        reg.attachment_decision_for_scopes(&oid("ev-forget-1"), std::slice::from_ref(&sc)),
        AttachmentDecision::Defer { .. }
    ));

    // Re-registering as Available must fail closed (cannot resurrect).
    assert_eq!(
        reg.register_evidence(ev, ext_available),
        RegistrationOutcome::Rejected(EvidenceRejection::ForgottenCannotResurrect {
            evidence_id: oid("ev-forget-1"),
        })
    );
}

// ---------------------------------------------------------------------------
// 8. P1-1: resume() validates caller-supplied staging.normalized invariants
// ---------------------------------------------------------------------------

#[test]
fn resume_rejects_forged_event_id_empty_values_wrong_stage_and_blank_digest() {
    struct CountingAuthority {
        calls: usize,
    }
    impl PublicationAuthority for CountingAuthority {
        fn obtain_proof(
            &mut self,
            staged: &StagedDerivative,
            lease: &WorkerLease,
        ) -> Result<PublicationProof, CompilerError> {
            self.calls += 1;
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

    let mut ledger = AdmissionLedger::new(InMemoryAdmissionLedger::new());
    let principal = oid("producer-resume-val");
    let work_id = oid("work-resume-val");
    let sc = scope("s-rv", "user:rv");
    ledger.register_producer(&principal, "reg-rv").unwrap();
    ledger
        .register_producer_work(ProducerRegistrationRequest {
            producer_work_item_id: work_id.clone(),
            producer_class: "compiler".into(),
            producer_identity: principal.clone(),
            source_refs: vec![oid("ev-valid")],
            source_lineage_digest: "lineage-rv".into(),
            scope_refs: vec![sc.clone()],
            operation_id: oid("op-rv"),
            correlation_id: oid("corr-rv"),
            causation_id: None,
            admission_canonical_commit_cursor: Some(oid("commit-rv")),
            canonical_commit_ref: CanonicalCommitRef::pending_d(),
            observed_fence_cursor: oid("fence-0"),
            permission_epoch: oid("epoch-1"),
            request_digest: "req-rv".into(),
            producer_schema_version: "v1".into(),
        })
        .unwrap();
    ledger
        .register_dependency(DependencyRegistrationRequest {
            dependency_registration_id: oid("dep-rv-1"),
            artifact_ref: oid("deriv-rv"),
            artifact_version: oid("pub-rv"),
            producer_work_item_id: work_id.clone(),
            derivation_run_id: oid("run-rv"),
            source_ref: oid("ev-valid"),
            source_version: None,
            provenance_ref: oid("prov-rv"),
            scope_refs: vec![sc],
            lineage_digest: "lineage-rv".into(),
            required_dependency_count: 1,
            request_digest: "dep-req-rv".into(),
        })
        .unwrap();

    let payload = "Valid normalized payload.".to_owned();
    let event = AcceptedEvent {
        event_id: identity("ev-valid"),
        receipt_id: identity("rcpt-rv"),
        payload_digest: digest_of(&payload),
        payload,
        compile_intent_durable: true,
    };
    let valid_normalized = NormalizationStage::run(
        ExtractionStage::run(IngestionStage::run(event, 1).unwrap(), 1).unwrap(),
        1,
    )
    .unwrap();

    let lease = WorkerLease {
        operation_id: identity("op-rv"),
        worker_id: identity("worker-rv"),
        generation: 1,
    };
    let mut execution = StageExecution::new(identity("op-rv"), StageName::Normalization);
    execution.state = ExecutionState::PublicationAdmission;
    execution.record_durable(StageName::Normalization);
    execution.lease = Some(lease.clone());

    let mut compiler = MemoryCompiler {
        authority: CountingAuthority { calls: 0 },
        admission: ledger,
    };

    let make_staging = |normalized| StagingInput {
        normalized,
        derivative_id: identity("deriv-rv"),
        publication_id: identity("pub-rv"),
        dependency_ids: vec![],
        dependency_closure_complete: false,
        producer_admitted: false,
        canonical_commit_cursor_recorded: false,
    };

    // 1. Forged event_id not in producer_request.source_refs.
    let mut forged_event = valid_normalized.clone();
    forged_event.event_id = identity("ev-forged");
    forged_event.provenance.source_event_id = identity("ev-forged");
    assert_eq!(
        compiler.resume(
            &execution,
            make_staging(forged_event),
            lease.clone(),
            1,
            &ProducerWorkItemId::new(work_id.clone()),
            &principal,
        ),
        Err(CompilerError::InvalidPublicationProof)
    );

    // 2. Empty values and whitespace-only values.
    let mut empty_values = valid_normalized.clone();
    empty_values.values.clear();
    assert_eq!(
        compiler.resume(
            &execution,
            make_staging(empty_values),
            lease.clone(),
            1,
            &ProducerWorkItemId::new(work_id.clone()),
            &principal,
        ),
        Err(CompilerError::InvalidNormalizedValue)
    );
    let mut blank_value = valid_normalized.clone();
    blank_value.values = vec!["   \t ".into()];
    assert_eq!(
        compiler.resume(
            &execution,
            make_staging(blank_value),
            lease.clone(),
            1,
            &ProducerWorkItemId::new(work_id.clone()),
            &principal,
        ),
        Err(CompilerError::InvalidNormalizedValue)
    );

    // 3. Wrong provenance.stage_name.
    let mut wrong_stage = valid_normalized.clone();
    wrong_stage.provenance.stage_name = StageName::Extraction;
    assert_eq!(
        compiler.resume(
            &execution,
            make_staging(wrong_stage),
            lease.clone(),
            1,
            &ProducerWorkItemId::new(work_id.clone()),
            &principal,
        ),
        Err(CompilerError::InvalidPublicationProof)
    );

    // 4. Empty source_payload_digest.
    let mut blank_digest = valid_normalized;
    blank_digest.provenance.source_payload_digest = "   ".into();
    assert_eq!(
        compiler.resume(
            &execution,
            make_staging(blank_digest),
            lease,
            1,
            &ProducerWorkItemId::new(work_id),
            &principal,
        ),
        Err(CompilerError::InvalidPublicationProof)
    );

    assert_eq!(compiler.authority.calls, 0);
}

// ---------------------------------------------------------------------------
// 9. P1-2: final_publication_gate replay checks structured receipt fields
// ---------------------------------------------------------------------------

#[test]
fn final_publication_gate_replay_rejects_tampered_structured_fields_even_with_same_digest() {
    let mut ledger = AdmissionLedger::new(InMemoryAdmissionLedger::new());
    let principal = oid("producer-replay");
    let work_id = oid("work-replay");
    let sc = scope("s-rep", "user:rep");
    ledger.register_producer(&principal, "reg-rep").unwrap();
    ledger
        .register_producer_work(ProducerRegistrationRequest {
            producer_work_item_id: work_id.clone(),
            producer_class: "compiler".into(),
            producer_identity: principal,
            source_refs: vec![oid("ev-rep")],
            source_lineage_digest: "lineage-rep".into(),
            scope_refs: vec![sc.clone()],
            operation_id: oid("op-rep"),
            correlation_id: oid("corr-rep"),
            causation_id: None,
            admission_canonical_commit_cursor: Some(oid("commit-rep")),
            canonical_commit_ref: CanonicalCommitRef::pending_d(),
            observed_fence_cursor: oid("fence-0"),
            permission_epoch: oid("epoch-1"),
            request_digest: "req-rep".into(),
            producer_schema_version: "v1".into(),
        })
        .unwrap();
    let dep_receipt = ledger
        .register_dependency(DependencyRegistrationRequest {
            dependency_registration_id: oid("dep-rep-1"),
            artifact_ref: oid("art-rep"),
            artifact_version: oid("ver-rep"),
            producer_work_item_id: work_id.clone(),
            derivation_run_id: oid("run-rep"),
            source_ref: oid("ev-rep"),
            source_version: None,
            provenance_ref: oid("prov-rep"),
            scope_refs: vec![sc.clone()],
            lineage_digest: "lineage-rep".into(),
            required_dependency_count: 1,
            request_digest: "dep-req-rep".into(),
        })
        .unwrap();

    let obs = ledger.observe_fence().unwrap();
    let base_req = PublicationGateRequest {
        publication_operation_id: oid("pub-op-rep"),
        artifact_ref: oid("art-rep"),
        artifact_version: oid("ver-rep"),
        producer_work_item_id: work_id,
        derivation_run_id: oid("run-rep"),
        attempt_id: oid("attempt-1"),
        lease_id: oid("lease-1"),
        dependency_receipt_ids: vec![dep_receipt.receipt_id],
        permission_epoch: oid("epoch-1"),
        observed_fence_generation: obs.fence_generation,
        observed_protocol_sequence: obs.protocol_sequence,
        scope_refs: vec![sc],
        request_digest: "fixed-digest-for-tamper-test".into(),
    };

    let first = ledger.final_publication_gate(base_req.clone()).unwrap();
    // Exact replay succeeds idempotently.
    assert_eq!(
        ledger.final_publication_gate(base_req.clone()).unwrap(),
        first
    );

    // Tampering any structured field while keeping the same request_digest must fail closed.
    let mut tampered_work = base_req.clone();
    tampered_work.producer_work_item_id = oid("work-other");
    assert!(matches!(
        ledger.final_publication_gate(tampered_work),
        Err(AdmissionError::IdempotencyConflict)
    ));

    let mut tampered_artifact = base_req.clone();
    tampered_artifact.artifact_ref = oid("art-other");
    assert!(matches!(
        ledger.final_publication_gate(tampered_artifact),
        Err(AdmissionError::IdempotencyConflict)
    ));

    let mut tampered_version = base_req.clone();
    tampered_version.artifact_version = oid("ver-other");
    assert!(matches!(
        ledger.final_publication_gate(tampered_version),
        Err(AdmissionError::IdempotencyConflict)
    ));

    let mut tampered_epoch = base_req.clone();
    tampered_epoch.permission_epoch = oid("epoch-999");
    assert!(matches!(
        ledger.final_publication_gate(tampered_epoch),
        Err(AdmissionError::IdempotencyConflict)
    ));

    let mut tampered_deps = base_req;
    tampered_deps.dependency_receipt_ids = vec![oid("dep-other")];
    assert!(matches!(
        ledger.final_publication_gate(tampered_deps),
        Err(AdmissionError::IdempotencyConflict)
    ));
}
