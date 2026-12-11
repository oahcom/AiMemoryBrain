use agent_integration::{
    AdapterError, ApplyOutcome, AttestationAuthority, BoundDeliveryRecord, ContextDeliveryAdapter,
    DeliveryIdentity, DeliveryPayload, FileContextDeliveryAdapter,
};
use bmcp_server::composition::ProductionMemoryReadComposition;
use bmcp_server::{
    AuthenticatedTransportIdentity, RequestOutcome, TransportAuthenticationError,
    TransportAuthenticator,
};
use memory_compiler::admission::{
    rfc3339_utc_now, AdmissionLedger, DependencyRegistrationRequest, ProducerRegistrationRequest,
};
use memory_compiler::authoritative_fence::{
    AuthoritativeCompilerFenceDecision, AuthoritativeCompilerFenceGate,
};
use memory_compiler::publication_authority::AdmissionPublicationAuthority;
use memory_compiler::{
    accepted_event_from, canonical_subject_digest, ExtractionStage, Identity, IngestionStage,
    MemoryCompiler, NormalizationStage, ProducerWorkItemId, PublicationAuthority,
    PublicationDisposition, StagingInput, StagingStage, WorkerLease,
};
use memory_context::{
    build_context, ContextBudget, ContextCandidate, ContextIdentity, ContextSnapshot, ContextTier,
};
use memory_domain::{
    Claim, ContentTrust, ContentTrustState, EpistemicStatus, IssuerId, Memory, MemoryLifecycle,
    MemoryVersion, OpaqueId, ScopeKind, ScopeRef, TaintSet, DEV_BASELINE_ISSUER,
};
use memory_event_store::{EventClassification, EventEnvelope};
use memory_event_store_sqlite::authoritative_fence::{
    AuthoritativeFenceError, AuthoritativeFenceProjection, AuthoritativeForgetFence,
    AuthoritativeTargetFenceProjection, AuthorityRestoreGate, CanonicalFenceTargetKind,
    D_AUTHORITY_ISSUER,
};
use memory_event_store_sqlite::{PayloadEventStoreExt, SqliteAdmissionLedger, SqliteEventStore};
use memory_storage::{CommitRequest, MemoryStorage, PrepareRequest};
use memory_storage_sqlite::forget::ForgetAuthorization;
use memory_storage_sqlite::SqliteMemoryStorage;
use memory_store::MemoryStore;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const SECRET_CANARY: &str = "five-layer-secret-canary-98712";
const PUBLIC_TEXT: &str = "five-layer-public-retained";
const TENANT_B_TEXT: &str = "tenant-b-isolated-secret-44109";

static NEXT_WORKSPACE: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "e2e-vs-01-{}-{}",
            std::process::id(),
            NEXT_WORKSPACE.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&path).expect("create temporary workspace");
        Self { path }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct MultiTenantTestAuthenticator;

impl TransportAuthenticator for MultiTenantTestAuthenticator {
    fn authenticate(
        &self,
        credential: &[u8],
    ) -> Result<AuthenticatedTransportIdentity, TransportAuthenticationError> {
        match credential {
            b"token-tenant-a" => AuthenticatedTransportIdentity::from_verified_claims(
                "principal-a",
                "tenant-a",
                "memory_reader",
                vec![
                    "memory.candidates.read".to_owned(),
                    "memory.verified.read".to_owned(),
                ],
                vec![
                    "memory.search_candidates".to_owned(),
                    "memory.read_verified".to_owned(),
                ],
            ),
            b"token-tenant-b" => AuthenticatedTransportIdentity::from_verified_claims(
                "principal-b",
                "tenant-b",
                "memory_reader",
                vec![
                    "memory.candidates.read".to_owned(),
                    "memory.verified.read".to_owned(),
                ],
                vec![
                    "memory.search_candidates".to_owned(),
                    "memory.read_verified".to_owned(),
                ],
            ),
            _ => Err(TransportAuthenticationError::InvalidCredential),
        }
    }
}

fn bmcp_tool_call(
    composition: &ProductionMemoryReadComposition,
    credential: &[u8],
    id: u64,
    tool: &str,
    arguments: Value,
) -> Value {
    let req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": tool,
            "arguments": arguments,
        }
    });
    let body = match composition.handle_request(
        req.to_string().as_bytes(),
        credential,
        &MultiTenantTestAuthenticator,
    ) {
        RequestOutcome::Responded { body } => body,
        other => panic!("expected Responded from BMCP, got {other:?}"),
    };
    serde_json::from_str(&body).expect("valid JSON-RPC response")
}

fn bmcp_inner_json(response: &Value) -> Value {
    let text = response
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing result.content[0].text in {response}"));
    serde_json::from_str(text).unwrap_or_else(|e| panic!("invalid inner JSON ({e}): {text}"))
}

fn oid(value: &str) -> OpaqueId {
    OpaqueId::new(value.to_owned()).expect("valid opaque id")
}

fn tenant_scope(tenant_id: &str) -> ScopeRef {
    ScopeRef {
        scope_id: oid(tenant_id),
        scope_kind: ScopeKind::Project,
        namespace_key: "tenant".to_owned(),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn make_envelope(
    scope_ref: &ScopeRef,
    source_id: &str,
    idem_key: &str,
    payload: &[u8],
) -> EventEnvelope {
    EventEnvelope {
        event_kind: "observation".into(),
        source_type: "e2e-vs-01".into(),
        source_id: oid(source_id),
        producer_actor_ref: oid("producer:e2e-vs-01"),
        scope_refs: vec![scope_ref.clone()],
        event_time: None,
        payload_ref: format!("payload-{source_id}"),
        payload_digest: sha256_hex(payload),
        classification: EventClassification::Observed,
        idempotency_key: idem_key.into(),
        retention_class: "default".into(),
        correlation_id: oid(&format!("corr-{source_id}")),
    }
}

fn make_memory_and_version(
    memory_name: &str,
    version_name: &str,
    claim_name: &str,
    source_name: &str,
    scope_ref: &ScopeRef,
    content: &str,
) -> (Memory, MemoryVersion) {
    let memory_id = oid(memory_name);
    let version_id = oid(version_name);
    let claim_id = oid(claim_name);
    let source_id = oid(source_name);

    let memory = Memory::from_parts_unchecked(
        memory_id.clone(),
        "semantic".into(),
        vec![scope_ref.clone()],
        None,
        MemoryLifecycle::Active,
        "default".into(),
        "normal".into(),
        "2026-12-01T00:00:00Z".into(),
        "2026-12-01T00:00:00Z".into(),
    );

    let claim = Claim {
        claim_id,
        subject_ref: memory_id.clone(),
        predicate: "content".into(),
        object_value: content.into(),
        polarity: "positive".into(),
        epistemic_status: EpistemicStatus::Reported,
        confidence: Some("high".into()),
        temporal_ref: None,
        asserted_at: "2026-12-01T00:00:00Z".into(),
        scope_refs: vec![scope_ref.clone()],
        qualifiers: vec![],
        evidence_refs: vec![source_id.clone()],
    };

    let revision = MemoryVersion {
        memory_version_id: version_id,
        memory_id,
        version_number: 1,
        parent_version_id: None,
        created_at: "2026-12-01T00:00:00Z".into(),
        author_kind: "e2e-vs-01".into(),
        change_reason: "initial".into(),
        claims: vec![claim],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![source_id],
        provenance_refs: vec![],
        content_digest: sha256_hex(content.as_bytes()),
        schema_version: "1".into(),
    };

    (memory, revision)
}

fn seed_principal_grants(db_path: &Path, principal_id: &str, tenant_id: &str, scopes: &[&str]) {
    let conn = rusqlite::Connection::open(db_path).expect("open auth conn");
    conn.execute(
        "INSERT OR IGNORE INTO memory_transport_identities
         (principal_id, tenant_id, principal_class, status, created_at, revoked_at)
         VALUES (?1, ?2, 'memory_reader', 'active', '2026-12-01T00:00:00Z', NULL)",
        rusqlite::params![principal_id, tenant_id],
    )
    .expect("seed transport identity");
    conn.execute(
        "INSERT OR REPLACE INTO memory_authorization_epochs
         (principal_id, tenant_id, grant_domain, epoch)
         VALUES (?1, ?2, 'memory', 1)",
        rusqlite::params![principal_id, tenant_id],
    )
    .expect("seed auth epoch");
    for grant_scope in scopes {
        conn.execute(
            "INSERT OR IGNORE INTO memory_authorization_grants
             (principal_id, tenant_id, grant_domain, scope_id, epoch, status)
             VALUES (?1, ?2, 'memory', ?3, 1, 'active')",
            rusqlite::params![principal_id, tenant_id, grant_scope],
        )
        .expect("seed auth grant");
    }
}

fn candidate_from_version(
    version: &MemoryVersion,
    scope_ref: &ScopeRef,
    taint: TaintSet,
) -> ContextCandidate {
    let content = version
        .claims
        .first()
        .map(|c| c.object_value.clone())
        .expect("version has claim");
    ContextCandidate {
        entry_id: oid(&format!("entry-{}", version.memory_id.as_str())),
        memory_id: version.memory_id.clone(),
        memory_version_id: version.memory_version_id.clone(),
        memory_lifecycle: MemoryLifecycle::Active,
        scope_refs: vec![scope_ref.clone()],
        tier: ContextTier::P0,
        priority: 100,
        activation_reason: "e2e-vs-01".into(),
        rendered_content: content,
        source_refs: version.source_refs.clone(),
        evidence_refs: version.source_refs.clone(),
        epistemic_qualifiers: vec![],
        content_hash: version.content_digest.clone(),
        taint,
    }
}

fn compile_context(
    context_id: &str,
    agent_id: &str,
    session_id: &str,
    scope_ref: &ScopeRef,
    version: u64,
    candidates: Vec<ContextCandidate>,
) -> ContextSnapshot {
    let identity = ContextIdentity {
        context_id: oid(context_id),
        scope_refs: vec![scope_ref.clone()],
        agent_id: oid(agent_id),
        agent_instance_id: oid("instance-e2e-vs-01"),
        session_id: oid(session_id),
        task_id: None,
        environment_id: None,
        purpose: "e2e-vs-01-five-layer".into(),
        schema_version: "1".into(),
    };

    build_context(
        identity,
        version,
        ContextBudget {
            max_entries: 16,
            max_rendered_bytes: 8192,
        },
        candidates,
    )
    .expect("compile context")
}

fn contains(snapshot: &ContextSnapshot, expected: &str) -> bool {
    snapshot
        .entries
        .iter()
        .any(|entry| entry.rendered_content.contains(expected))
}

#[test]
fn e2e_vs_01_five_layer_write_compile_deliver_forget_revoke_and_restore_anti_resurrection() {
    let workspace = TempWorkspace::new();

    let db_path = workspace.path("unified.sqlite");
    let backup_path = workspace.path("pre-forget-backup.sqlite");
    let admission_path = workspace.path("admission.sqlite");
    let fence_path = workspace.path("authoritative-fence.sqlite");
    let adapter_dir = workspace.path("adapter");
    let restored_path = workspace.path("restored.sqlite");

    let tenant_a_scope = tenant_scope("tenant-a");
    let tenant_b_scope = tenant_scope("tenant-b");

    // Stage 1: Unified single-SQLite-file initialization + single BEGIN IMMEDIATE UoW
    // spanning EventStore acceptance + Storage create_memory + commit_version_with_trust + FTS5.
    {
        let _es = SqliteEventStore::open(&db_path).expect("init event store schema on unified db");
        let mut storage =
            SqliteMemoryStorage::open(&db_path).expect("init storage schema on unified db");

        // Verify uncommitted UoW drop rolls back BOTH EventStore and Storage writes.
        {
            let mut tx = storage.begin_write().expect("begin rollback UoW");
            let (m_roll, v_roll) = make_memory_and_version(
                "memory-rollback",
                "version-rollback",
                "claim-rollback",
                "source-rollback",
                &tenant_a_scope,
                "must-not-commit",
            );
            SqliteEventStore::accept_in_transaction(
                &tx,
                make_envelope(
                    &tenant_a_scope,
                    "memory-rollback",
                    "idem-rollback",
                    b"must-not-commit",
                ),
                std::slice::from_ref(&tenant_a_scope),
            )
            .expect("accept in rollback tx");
            tx.create_memory(m_roll, std::slice::from_ref(&tenant_a_scope))
                .expect("create_memory in rollback tx");
            tx.commit_version(
                CommitRequest {
                    memory_id: oid("memory-rollback"),
                    expected_current_version: None,
                    new_version: v_roll,
                    idempotency_key: "seed-rollback".into(),
                    request_digest: sha256_hex(b"must-not-commit"),
                },
                std::slice::from_ref(&tenant_a_scope),
            )
            .expect("commit_version in rollback tx");
            // Drop without commit.
        }
        assert!(storage
            .read_current(
                &oid("memory-rollback"),
                std::slice::from_ref(&tenant_a_scope)
            )
            .expect("read after rollback")
            .is_none());

        // Single BEGIN IMMEDIATE UoW committing EventStore + Storage + FTS5 for tenant-a & tenant-b.
        {
            let mut tx = storage.begin_write().expect("begin unified UoW");

            // 1) Tenant A secret memory (trusted/clean).
            let (m_secret, v_secret) = make_memory_and_version(
                "memory-secret",
                "version-secret",
                "claim-secret",
                "source-memory-secret",
                &tenant_a_scope,
                SECRET_CANARY,
            );
            SqliteEventStore::accept_in_transaction(
                &tx,
                make_envelope(
                    &tenant_a_scope,
                    "memory-secret",
                    "idem-secret",
                    SECRET_CANARY.as_bytes(),
                ),
                std::slice::from_ref(&tenant_a_scope),
            )
            .expect("accept secret event in UoW");
            tx.create_memory(m_secret, std::slice::from_ref(&tenant_a_scope))
                .expect("create secret memory in UoW");
            tx.commit_version_with_trust(
                CommitRequest {
                    memory_id: oid("memory-secret"),
                    expected_current_version: None,
                    new_version: v_secret,
                    idempotency_key: "seed-memory-secret".into(),
                    request_digest: sha256_hex(SECRET_CANARY.as_bytes()),
                },
                ContentTrustState::new(ContentTrust::Trusted, TaintSet::clean()),
                std::slice::from_ref(&tenant_a_scope),
            )
            .expect("commit secret version in UoW");
            tx.upsert_fts5_entry(
                "memory-secret",
                "version-secret",
                SECRET_CANARY,
                std::slice::from_ref(&tenant_a_scope),
            )
            .expect("index secret in FTS5 in UoW");

            // 2) Tenant A public memory (unverified/tainted source -> taint must survive every hop).
            let (m_public, v_public) = make_memory_and_version(
                "memory-public",
                "version-public",
                "claim-public",
                "source-memory-public",
                &tenant_a_scope,
                PUBLIC_TEXT,
            );
            SqliteEventStore::accept_in_transaction(
                &tx,
                make_envelope(
                    &tenant_a_scope,
                    "memory-public",
                    "idem-public",
                    PUBLIC_TEXT.as_bytes(),
                ),
                std::slice::from_ref(&tenant_a_scope),
            )
            .expect("accept public event in UoW");
            tx.create_memory(m_public, std::slice::from_ref(&tenant_a_scope))
                .expect("create public memory in UoW");
            tx.commit_version_with_trust(
                CommitRequest {
                    memory_id: oid("memory-public"),
                    expected_current_version: None,
                    new_version: v_public,
                    idempotency_key: "seed-memory-public".into(),
                    request_digest: sha256_hex(PUBLIC_TEXT.as_bytes()),
                },
                ContentTrustState::new(ContentTrust::Unverified, TaintSet::untrusted_source()),
                std::slice::from_ref(&tenant_a_scope),
            )
            .expect("commit public version in UoW");
            tx.upsert_fts5_entry(
                "memory-public",
                "version-public",
                PUBLIC_TEXT,
                std::slice::from_ref(&tenant_a_scope),
            )
            .expect("index public in FTS5 in UoW");

            // 3) Tenant B isolated memory.
            let (m_b, v_b) = make_memory_and_version(
                "memory-tenant-b",
                "version-tenant-b",
                "claim-tenant-b",
                "source-memory-tenant-b",
                &tenant_b_scope,
                TENANT_B_TEXT,
            );
            SqliteEventStore::accept_in_transaction(
                &tx,
                make_envelope(
                    &tenant_b_scope,
                    "memory-tenant-b",
                    "idem-tenant-b",
                    TENANT_B_TEXT.as_bytes(),
                ),
                std::slice::from_ref(&tenant_b_scope),
            )
            .expect("accept tenant-b event in UoW");
            tx.create_memory(m_b, std::slice::from_ref(&tenant_b_scope))
                .expect("create tenant-b memory in UoW");
            tx.commit_version_with_trust(
                CommitRequest {
                    memory_id: oid("memory-tenant-b"),
                    expected_current_version: None,
                    new_version: v_b,
                    idempotency_key: "seed-memory-tenant-b".into(),
                    request_digest: sha256_hex(TENANT_B_TEXT.as_bytes()),
                },
                ContentTrustState::new(ContentTrust::Trusted, TaintSet::clean()),
                std::slice::from_ref(&tenant_b_scope),
            )
            .expect("commit tenant-b version in UoW");
            tx.upsert_fts5_entry(
                "memory-tenant-b",
                "version-tenant-b",
                TENANT_B_TEXT,
                std::slice::from_ref(&tenant_b_scope),
            )
            .expect("index tenant-b in FTS5 in UoW");

            tx.commit()
                .expect("commit unified EventStore+Storage+FTS5 UoW");
        }
    }

    // Seed transport identities & grants for tenant-a and tenant-b on unified.sqlite.
    seed_principal_grants(
        &db_path,
        "principal-a",
        "tenant-a",
        &[
            "memory.candidates.read",
            "memory.verified.read",
            "memory:forget",
            "memory:forget:memory-secret",
        ],
    );
    seed_principal_grants(
        &db_path,
        "principal-b",
        "tenant-b",
        &["memory.candidates.read", "memory.verified.read"],
    );

    // Stage 2: Real EventStore payload acceptance + MemoryCompiler::compile publication path.
    {
        let mut es = SqliteEventStore::open(&db_path).expect("open event store");
        let compile_payload = br#"{"fact":"compiled-derivative-from-event-store"}"#;
        let compile_envelope = make_envelope(
            &tenant_a_scope,
            "source-memory-public",
            "idem-compile-public-v2",
            compile_payload,
        );
        let receipt = es
            .accept_with_payload(
                compile_envelope,
                compile_payload,
                std::slice::from_ref(&tenant_a_scope),
            )
            .expect("accept payload event for compiler");
        let intents = es
            .pending_compile_intents()
            .expect("read pending compile intents");
        let intent = intents
            .into_iter()
            .find(|item| item.payload_bytes() == compile_payload)
            .expect("pending compile intent for accepted payload");

        let mut store = MemoryStore::new(SqliteMemoryStorage::open(&db_path).expect("open store"));
        let derivative_version = MemoryVersion {
            memory_version_id: oid("version-public-v2"),
            memory_id: oid("memory-public"),
            version_number: 2,
            parent_version_id: Some(oid("version-public")),
            created_at: "2026-12-01T00:01:00Z".into(),
            author_kind: "memory-compiler".into(),
            change_reason: "e2e-vs-01-compile".into(),
            claims: vec![Claim {
                claim_id: oid("claim-public-v2"),
                subject_ref: oid("memory-public"),
                predicate: "content".into(),
                object_value: format!("{PUBLIC_TEXT} [compiled]"),
                polarity: "positive".into(),
                epistemic_status: EpistemicStatus::Verified,
                confidence: Some("high".into()),
                temporal_ref: None,
                asserted_at: "2026-12-01T00:01:00Z".into(),
                scope_refs: vec![tenant_a_scope.clone()],
                qualifiers: vec![],
                evidence_refs: vec![oid("source-memory-public")],
            }],
            entity_refs: vec![],
            relation_refs: vec![],
            source_refs: vec![oid("source-memory-public")],
            provenance_refs: vec![],
            content_digest: sha256_hex(compile_payload),
            schema_version: "1".into(),
        };
        store
            .prepare_version(
                PrepareRequest {
                    memory_id: oid("memory-public"),
                    expected_current_version: Some(oid("version-public")),
                    new_version: derivative_version,
                    idempotency_key: "prepare-public-v2".into(),
                    request_digest: sha256_hex(compile_payload),
                    publication_id: "pub-e2e-vs-01".into(),
                    generation: 1,
                },
                std::slice::from_ref(&tenant_a_scope),
            )
            .expect("prepare derivative version");
        let storage_for_auth = store.into_storage();

        let mut admission = AdmissionLedger::new(
            SqliteAdmissionLedger::open(&admission_path).expect("open admission ledger"),
        );
        admission.initialize().expect("init admission ledger");

        let accepted = accepted_event_from(&intent).expect("accepted event from intent");
        let ingested = IngestionStage::run(accepted.clone(), 1).expect("ingestion stage");
        let extracted = ExtractionStage::run(ingested, 1).expect("extraction stage");
        let normalized = NormalizationStage::run(extracted, 1).expect("normalization stage");
        let event_id = receipt.event_id.as_str().to_owned();
        let staging = StagingInput {
            normalized,
            derivative_id: Identity(format!("derivative:{event_id}")),
            publication_id: Identity("pub-e2e-vs-01".into()),
            dependency_ids: vec![Identity("source-memory-public".into())],
            dependency_closure_complete: true,
            producer_admitted: true,
            canonical_commit_cursor_recorded: true,
        };
        let preview = StagingStage::run(staging.clone(), 1).expect("staging preview");
        let subject = canonical_subject_digest(&preview.provenance).expect("subject digest");
        let commit_id = oid(&format!("canonical-commit:{event_id}"));
        let issued_ref = admission
            .issue_canonical_commit(
                &commit_id,
                &IssuerId::new(DEV_BASELINE_ISSUER).expect("dev baseline issuer"),
                &subject,
                &rfc3339_utc_now(),
            )
            .expect("issue canonical commit");

        let work_item_id = ProducerWorkItemId::new(oid(&format!("work:{event_id}")));
        let producer_identity = oid("producer:e2e-vs-01");
        admission
            .register_producer(&producer_identity, "e2e-registry-digest")
            .expect("register producer");
        admission
            .register_producer_work(ProducerRegistrationRequest {
                producer_work_item_id: work_item_id.as_opaque_id().clone(),
                producer_class: "compiler".into(),
                producer_identity: producer_identity.clone(),
                source_refs: vec![oid("source-memory-public")],
                source_lineage_digest: format!("lineage:{event_id}"),
                scope_refs: vec![tenant_a_scope.clone()],
                operation_id: oid(&format!("op:{event_id}")),
                correlation_id: oid(&format!("corr:{event_id}")),
                causation_id: None,
                admission_canonical_commit_cursor: Some(commit_id),
                canonical_commit_ref: issued_ref,
                observed_fence_cursor: oid("fence:0"),
                permission_epoch: oid("permission-epoch:1"),
                request_digest: format!("req:{event_id}"),
                producer_schema_version: "1".into(),
            })
            .expect("register producer work");
        admission
            .register_dependency(DependencyRegistrationRequest {
                dependency_registration_id: oid(&format!("dep:{event_id}")),
                artifact_ref: oid(&format!("derivative:{event_id}")),
                artifact_version: oid("pub-e2e-vs-01"),
                producer_work_item_id: work_item_id.as_opaque_id().clone(),
                derivation_run_id: oid(&format!("run:{event_id}")),
                source_ref: oid("source-memory-public"),
                source_version: None,
                provenance_ref: oid(&format!("prov:{event_id}")),
                scope_refs: vec![tenant_a_scope.clone()],
                lineage_digest: format!("lineage:{event_id}"),
                required_dependency_count: 1,
                request_digest: format!("dep-req:{event_id}"),
            })
            .expect("register dependency");

        let authority_admission = AdmissionLedger::new(
            SqliteAdmissionLedger::open(&admission_path).expect("open authority admission"),
        );
        let authority = AdmissionPublicationAuthority::new(
            authority_admission,
            &storage_for_auth,
            work_item_id.clone(),
            producer_identity.clone(),
        );
        let lease = WorkerLease {
            operation_id: Identity(format!("op:{event_id}")),
            worker_id: Identity("e2e-compiler-worker".into()),
            generation: 1,
        };
        let mut compiler = MemoryCompiler {
            authority,
            admission,
        };
        let compile_outcome = compiler
            .compile(
                accepted,
                staging,
                lease.clone(),
                1,
                &work_item_id,
                &producer_identity,
            )
            .expect("MemoryCompiler::compile succeeds");
        assert_eq!(
            compile_outcome.disposition,
            PublicationDisposition::Suppressed,
            "with canonical commit confirmed and GAP-13 participant flags unissued, compiler must reach Suppressed"
        );
        let proof = compiler
            .authority
            .obtain_proof(&compile_outcome.derivative, &lease)
            .expect("obtain publication proof");
        assert!(proof.producer_admitted, "producer must be admitted");
        assert!(
            proof.dependency_closure_complete,
            "dependency closure must be complete"
        );
        assert!(
            proof.canonical_commit_confirmed,
            "canonical commit must be confirmed"
        );
        assert!(
            proof.storage_prepared_hidden,
            "storage hidden preparation must be verified"
        );
    }

    // Flush WAL cleanly and take the pre-Forget backup of the unified SQLite file.
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open for checkpoint");
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }
    fs::copy(&db_path, &backup_path).expect("copy pre-forget backup");

    // Stage 3: Authenticated BMCP retrieval via ProductionMemoryReadComposition::open +
    // tenant-b isolation + taint preservation.
    {
        let composition = ProductionMemoryReadComposition::open(&db_path)
            .expect("open BMCP production composition");
        let search_a = bmcp_tool_call(
            &composition,
            b"token-tenant-a",
            1,
            "memory.search_candidates",
            serde_json::json!({"query": "five-layer", "limit": 10}),
        );
        assert_eq!(
            search_a.pointer("/result/isError").and_then(Value::as_bool),
            Some(false),
            "tenant-a BMCP search must succeed: {search_a}"
        );
        let inner_a = bmcp_inner_json(&search_a);
        let inner_a_str = inner_a.to_string();
        assert!(inner_a_str.contains("memory-secret"), "{inner_a}");
        assert!(inner_a_str.contains("memory-public"), "{inner_a}");
        assert!(
            !inner_a_str.contains("memory-tenant-b"),
            "tenant-a must never see tenant-b via BMCP: {inner_a}"
        );

        let read_a_b = bmcp_tool_call(
            &composition,
            b"token-tenant-a",
            2,
            "memory.read_verified",
            serde_json::json!({"candidate_id": "memory-tenant-b|version-tenant-b"}),
        );
        assert!(
            !read_a_b.to_string().contains(TENANT_B_TEXT),
            "tenant-a must not read tenant-b content via BMCP: {read_a_b}"
        );

        let read_b_own = bmcp_tool_call(
            &composition,
            b"token-tenant-b",
            3,
            "memory.read_verified",
            serde_json::json!({"candidate_id": "memory-tenant-b|version-tenant-b"}),
        );
        assert_eq!(
            read_b_own
                .pointer("/result/isError")
                .and_then(Value::as_bool),
            Some(false),
            "tenant-b BMCP read of own memory must succeed: {read_b_own}"
        );
        assert!(
            read_b_own.to_string().contains(TENANT_B_TEXT),
            "{read_b_own}"
        );
    }

    // Verify canonical storage & taint before Forget.
    let (secret_v1, public_v1, public_trust) = {
        let storage = SqliteMemoryStorage::open(&db_path).expect("open storage");
        let sv = storage
            .read_current(&oid("memory-secret"), std::slice::from_ref(&tenant_a_scope))
            .expect("read secret")
            .expect("secret exists before forget");
        let pv = storage
            .read_current(&oid("memory-public"), std::slice::from_ref(&tenant_a_scope))
            .expect("read public")
            .expect("public exists before forget");
        let trust = storage
            .read_content_trust(
                &oid("memory-public"),
                &pv.memory_version_id,
                std::slice::from_ref(&tenant_a_scope),
            )
            .expect("read content trust")
            .expect("public trust declared");
        assert_eq!(trust.trust(), ContentTrust::Unverified);
        assert_eq!(trust.taint(), TaintSet::untrusted_source());

        // Tenant isolation: tenant-a cannot read tenant-b, and tenant-b cannot read tenant-a.
        assert!(storage
            .read_current(
                &oid("memory-tenant-b"),
                std::slice::from_ref(&tenant_a_scope)
            )
            .expect("cross-tenant read")
            .is_none());
        assert!(storage
            .read_current(&oid("memory-secret"), std::slice::from_ref(&tenant_b_scope))
            .expect("cross-tenant read")
            .is_none());
        assert!(storage
            .read_current(
                &oid("memory-tenant-b"),
                std::slice::from_ref(&tenant_b_scope)
            )
            .expect("tenant-b own read")
            .is_some());
        (sv, pv, trust)
    };

    // Stage 4: Context assembly from retrieved canonical versions + FileContextDeliveryAdapter
    // + BoundDeliveryRecord HMAC-bound Applied attestation.
    let fence =
        AuthoritativeForgetFence::open(&fence_path).expect("open authoritative forget fence");
    assert!(matches!(
        AuthoritativeCompilerFenceGate::from_fence(
            AuthoritativeForgetFence::open(&fence_path).expect("open fence"),
        )
        .evaluate_scopes(std::slice::from_ref(&tenant_a_scope), 0, 0),
        Ok(AuthoritativeCompilerFenceDecision::Allowed)
    ));

    let v1 = compile_context(
        "context-v1",
        "agent-e2e-vs-01",
        "sess-e2e",
        &tenant_a_scope,
        1,
        vec![
            candidate_from_version(&secret_v1, &tenant_a_scope, TaintSet::clean()),
            candidate_from_version(&public_v1, &tenant_a_scope, public_trust.taint()),
        ],
    );
    assert!(contains(&v1, SECRET_CANARY));
    assert!(contains(&v1, PUBLIC_TEXT));
    // Taint must be preserved into the assembled ContextSnapshot.
    let public_entry = v1
        .entries
        .iter()
        .find(|e| e.memory_id == oid("memory-public"))
        .expect("public entry in v1");
    assert_eq!(public_entry.taint, TaintSet::untrusted_source());

    let mut adapter = FileContextDeliveryAdapter::open(&adapter_dir).expect("open adapter");
    let v1_payload = DeliveryPayload::from_snapshot(&v1).expect("payload v1");
    assert_eq!(
        adapter.apply("sess-e2e", v1_payload),
        Ok(ApplyOutcome::MaterializedLocally)
    );
    assert_eq!(adapter.applied_snapshot("sess-e2e").unwrap().version(), 1);

    let v1_bytes = v1.serialize().expect("serialize v1").into_bytes();
    let delivery_identity = DeliveryIdentity::new(
        "delivery-e2e-v1",
        "context-v1",
        "sess-e2e",
        1,
        "file-adapter",
        "file-adapter-inst-1",
        "instance-e2e-vs-01",
        "boundary-e2e-1",
        "2026-12-01T00:05:00Z",
    )
    .expect("valid delivery identity");
    let authority =
        AttestationAuthority::new("attest-auth-e2e", [0x33; 32]).expect("attestation authority");
    let mut record = BoundDeliveryRecord::new(delivery_identity.clone(), authority.verifier())
        .expect("bound delivery record");
    record
        .mark_materialized_locally()
        .expect("mark materialized locally");
    assert!(
        record.applied_attestation().is_none(),
        "local materialization must not advance attestation to Applied"
    );
    record.mark_received().expect("mark received");
    record.mark_accepted().expect("mark accepted");
    let proof = authority
        .issue_applied(&delivery_identity, &v1_bytes)
        .expect("issue bound applied attestation");
    // Tampered bytes must be rejected on a fresh record (leaving it un-applied).
    let mut tampered_record =
        BoundDeliveryRecord::new(delivery_identity.clone(), authority.verifier())
            .expect("bound delivery record for tamper check");
    tampered_record
        .mark_materialized_locally()
        .expect("mark tampered materialized");
    tampered_record
        .mark_received()
        .expect("mark tampered received");
    tampered_record
        .mark_accepted()
        .expect("mark tampered accepted");
    assert!(tampered_record
        .verify_and_record_applied(proof.clone(), b"tampered-region-bytes")
        .is_err());
    assert!(tampered_record.applied_attestation().is_none());
    // Authentic bytes advance record to Applied.
    assert_eq!(record.verify_and_record_applied(proof, &v1_bytes), Ok(()));
    assert!(record.applied_attestation().is_some());

    // Stage 5: Real forget_t1_authorized + forget_t2 + authoritative target fence + v2 revocation.
    {
        let mut storage = SqliteMemoryStorage::open(&db_path).expect("open storage for forget");
        let required = vec![
            "memory:forget".to_owned(),
            "memory:forget:memory-secret".to_owned(),
        ];
        let auth = ForgetAuthorization {
            principal_id: "principal-a",
            tenant_id: "tenant-a",
            nonce: "nonce-e2e-vs-01-forget",
            required_scopes: &required,
        };
        let fence_seq = storage
            .forget_t1_authorized(
                &oid("memory-secret"),
                "sha256:forget-memory-secret",
                std::slice::from_ref(&tenant_a_scope),
                &auth,
            )
            .expect("forget_t1_authorized succeeds");
        assert!(fence_seq >= 1);

        assert!(storage
            .read_current(&oid("memory-secret"), std::slice::from_ref(&tenant_a_scope))
            .expect("read after T1")
            .is_none());
        assert!(storage
            .read_current(&oid("memory-public"), std::slice::from_ref(&tenant_a_scope))
            .expect("public survives T1")
            .is_some());

        let t2 = storage
            .forget_t2(&oid("memory-secret"), SECRET_CANARY.as_bytes())
            .expect("forget_t2 physical reclaim succeeds");
        assert_eq!(t2.canary_hits, 0);
        assert_eq!(t2.cleanup_state, "done");
    }

    // Record the D-authoritative target fence in AuthoritativeForgetFence.
    let target_projection = AuthoritativeTargetFenceProjection {
        target_kind: CanonicalFenceTargetKind::Memory,
        target_id: "memory-secret".into(),
        namespace_key: "tenant".into(),
        issuer: D_AUTHORITY_ISSUER.into(),
        d_fence_generation: 1,
        d_commit_cursor: 100,
        i_permission_epoch: 1,
        reason_digest: "sha256:forget-memory-secret".into(),
    };
    fence
        .apply_target_projection(&target_projection)
        .expect("apply authoritative D target projection");

    let v2 = compile_context(
        "context-v2",
        "agent-e2e-vs-01",
        "sess-e2e",
        &tenant_a_scope,
        2,
        vec![candidate_from_version(
            &public_v1,
            &tenant_a_scope,
            public_trust.taint(),
        )],
    );
    assert!(!contains(&v2, SECRET_CANARY));
    assert!(contains(&v2, PUBLIC_TEXT));

    assert_eq!(
        adapter.apply("sess-e2e", DeliveryPayload::from_snapshot(&v2).unwrap()),
        Ok(ApplyOutcome::MaterializedLocally)
    );
    drop(adapter);

    let mut reopened = FileContextDeliveryAdapter::open(&adapter_dir).unwrap();
    assert_eq!(reopened.applied_snapshot("sess-e2e").unwrap().version(), 2);
    assert_eq!(
        reopened.apply("sess-e2e", DeliveryPayload::from_snapshot(&v1).unwrap()),
        Err(AdapterError::VersionMismatch {
            expected: 3,
            received: 1,
        })
    );

    // Stage 6: Reject insufficient restore authority, then restore pre-Forget backup
    // WITHOUT ANY manual post-restore advance_fence_for_target!
    let insufficient = fence
        .restore_backup_with_gate(
            &backup_path,
            &restored_path,
            &AuthorityRestoreGate {
                required_projections: Vec::new(),
                required_targets: vec![AuthoritativeTargetFenceProjection {
                    d_fence_generation: 2,
                    ..target_projection.clone()
                }],
            },
        )
        .expect_err("restore must reject insufficient authority");
    assert!(matches!(
        insufficient,
        AuthoritativeFenceError::StaleProjection(_)
    ));
    assert!(!restored_path.exists());

    fence
        .restore_backup_with_gate(
            &backup_path,
            &restored_path,
            &AuthorityRestoreGate {
                required_projections: Vec::new(),
                required_targets: vec![target_projection],
            },
        )
        .expect("restore with authoritative target fence");

    // ZERO manual post-restore advance_fence_for_target!
    // First post-restore BMCP search/read MUST immediately suppress memory-secret
    // while preserving memory-public and tenant-b isolation!
    {
        let restored_bmcp = ProductionMemoryReadComposition::open(&restored_path)
            .expect("open BMCP on restored DB");
        let post_search = bmcp_tool_call(
            &restored_bmcp,
            b"token-tenant-a",
            10,
            "memory.search_candidates",
            serde_json::json!({"query": "five-layer", "limit": 10}),
        );
        assert_eq!(
            post_search
                .pointer("/result/isError")
                .and_then(Value::as_bool),
            Some(false),
            "post-restore BMCP search must succeed: {post_search}"
        );
        let post_inner = bmcp_inner_json(&post_search).to_string();
        assert!(
            !post_inner.contains("memory-secret") && !post_inner.contains(SECRET_CANARY),
            "first post-restore BMCP search must suppress forgotten secret: {post_inner}"
        );
        assert!(
            post_inner.contains("memory-public"),
            "post-restore BMCP search must retain public memory: {post_inner}"
        );

        let post_read_secret = bmcp_tool_call(
            &restored_bmcp,
            b"token-tenant-a",
            11,
            "memory.read_verified",
            serde_json::json!({"candidate_id": "memory-secret|version-secret"}),
        );
        assert!(
            !post_read_secret.to_string().contains(SECRET_CANARY),
            "first post-restore BMCP read_verified must suppress secret: {post_read_secret}"
        );
    }

    // First post-restore direct Storage read & T2 physical purge.
    let mut restored_storage =
        SqliteMemoryStorage::open(&restored_path).expect("open restored storage");
    assert!(restored_storage
        .is_canonical_target_fenced(
            memory_storage_sqlite::CanonicalFenceTargetKind::Memory,
            "memory-secret"
        )
        .expect("check restored fence"));
    assert!(restored_storage
        .read_current(&oid("memory-secret"), std::slice::from_ref(&tenant_a_scope))
        .expect("first post-restore read of secret")
        .is_none());
    assert!(restored_storage
        .read_memory(&oid("memory-secret"), std::slice::from_ref(&tenant_a_scope))
        .expect("first post-restore read_memory of secret")
        .is_none());
    let restored_public = restored_storage
        .read_current(&oid("memory-public"), std::slice::from_ref(&tenant_a_scope))
        .expect("first post-restore read of public")
        .expect("public survives restore");
    assert!(restored_storage
        .read_current(
            &oid("memory-tenant-b"),
            std::slice::from_ref(&tenant_b_scope)
        )
        .expect("tenant-b survives restore")
        .is_some());

    // Pre-T2 FTS5 index erasure must already be enforced atomically during restore.
    assert_eq!(
        restored_storage
            .fts5_indexed_match_count(SECRET_CANARY)
            .expect("check post-restore FTS5 canary count"),
        0,
        "post-restore FTS5 index must already contain 0 matches for forgotten canary before T2"
    );

    // T2 physical canary purge runs cleanly on the restored DB without manual re-projection.
    let restored_t2 = restored_storage
        .forget_t2(&oid("memory-secret"), SECRET_CANARY.as_bytes())
        .expect("post-restore forget_t2 succeeds");
    assert_eq!(restored_t2.canary_hits, 0);
    assert_eq!(restored_t2.cleanup_state, "done");

    let restored_context = compile_context(
        "context-restored",
        "agent-e2e-vs-01",
        "sess-restored",
        &tenant_a_scope,
        1,
        vec![candidate_from_version(
            &restored_public,
            &tenant_a_scope,
            public_trust.taint(),
        )],
    );
    assert!(!contains(&restored_context, SECRET_CANARY));
    assert!(contains(&restored_context, PUBLIC_TEXT));
}

#[test]
fn e2e_vs_01_without_d_authority_or_with_non_d_issuer_fails_closed() {
    let workspace = TempWorkspace::new();
    let fence_path = workspace.path("non-d-authority.sqlite");

    let fence =
        AuthoritativeForgetFence::open(&fence_path).expect("open empty authoritative fence");

    let non_d_projection = AuthoritativeFenceProjection {
        namespace_key: "user:non-d-authority".into(),
        issuer: "I".into(),
        d_fence_generation: 1,
        d_commit_cursor: 1,
        i_permission_epoch: 1,
        reason_digest: "sha256:non-d-authority-attempt".into(),
    };

    assert!(matches!(
        fence.apply_projection(&non_d_projection),
        Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
            "projection was not issued by D"
        ))
    ));

    assert_eq!(
        fence
            .projection_for("user:non-d-authority")
            .expect("read namespace projection"),
        None,
        "a non-D projection must not be persisted"
    );

    assert!(
        !fence
            .is_namespace_fenced("user:non-d-authority")
            .expect("check namespace fence"),
        "a rejected non-D projection must not establish a namespace fence"
    );
}
