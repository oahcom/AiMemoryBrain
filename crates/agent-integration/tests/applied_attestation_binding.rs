use agent_integration::{
    managed_region_digest, ApplyOutcome, AttestationAuthority, AttestationError,
    BoundAppliedAttestation, BoundDeliveryRecord, BoundDeliveryState, ContextDeliveryAdapter,
    DeliveryIdentity, DeliveryPayload, FileContextDeliveryAdapter,
};
use memory_context::{
    build_context, ContextBudget, ContextCandidate, ContextIdentity, ContextTier,
};
use memory_domain::{MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);
const REGION: &[u8] = b"managed memory bytes at the inference boundary";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after UNIX epoch")
            .as_nanos();
        let counter = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "applied-attestation-binding-{}-{timestamp}-{counter}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("temporary directory must be created");
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("fixture ID must be valid")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("scope-1"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:attestation-binding-test".into(),
    }
}

fn context_identity() -> ContextIdentity {
    ContextIdentity {
        context_id: id("context-1"),
        scope_refs: vec![scope()],
        agent_id: id("agent-1"),
        agent_instance_id: id("agent-instance-1"),
        session_id: id("session-attestation"),
        task_id: None,
        environment_id: None,
        purpose: "applied attestation binding test".into(),
        schema_version: "1".into(),
    }
}

fn snapshot() -> memory_context::ContextSnapshot {
    let candidate = ContextCandidate {
        entry_id: id("entry-1"),
        memory_id: id("memory-1"),
        memory_version_id: id("memory-version-1"),
        memory_lifecycle: MemoryLifecycle::Active,
        scope_refs: vec![scope()],
        tier: ContextTier::P0,
        priority: 100,
        activation_reason: "test fixture".into(),
        rendered_content: "managed memory content".into(),
        source_refs: vec![id("source-1")],
        evidence_refs: vec![id("evidence-1")],
        epistemic_qualifiers: vec![],
        content_hash: "sha256:test-content".into(),
        taint: memory_domain::TaintSet::clean(),
    };
    build_context(
        context_identity(),
        1,
        ContextBudget {
            max_entries: 8,
            max_rendered_bytes: 4096,
        },
        vec![candidate],
    )
    .expect("valid context snapshot")
}

fn delivery_identity() -> DeliveryIdentity {
    DeliveryIdentity::new(
        "delivery-1871",
        "context-1",
        "session-1",
        42,
        "adapter-1",
        "adapter-instance-1",
        "agent-instance-1",
        "boundary-1",
        "2026-12-01T12:00:00Z",
    )
    .expect("valid delivery identity")
}

fn authority(key: u8) -> AttestationAuthority {
    AttestationAuthority::new("authority-test", [key; 32]).expect("valid authority")
}

fn attestation(
    identity: &DeliveryIdentity,
    region: &[u8],
    signer: &AttestationAuthority,
) -> BoundAppliedAttestation {
    signer
        .issue_applied(identity, region)
        .expect("authority signs valid delivery")
}

fn accepted_record(identity: DeliveryIdentity) -> BoundDeliveryRecord {
    let trusted = authority(7);
    let mut record =
        BoundDeliveryRecord::new(identity, trusted.verifier()).expect("valid delivery identity");
    record.mark_received().expect("delivery can be received");
    record
        .mark_accepted()
        .expect("received delivery can be accepted");
    record
}

#[test]
fn file_adapter_reports_local_materialization_and_idempotent_replay() {
    let root = TempDir::new();
    let snapshot = snapshot();
    let payload = DeliveryPayload::from_snapshot(&snapshot).expect("valid delivery payload");
    let mut adapter =
        FileContextDeliveryAdapter::open(root.path()).expect("open file delivery adapter");

    assert_eq!(
        adapter.apply("session-attestation", payload.clone()),
        Ok(ApplyOutcome::MaterializedLocally)
    );
    assert_eq!(
        adapter.apply("session-attestation", payload),
        Ok(ApplyOutcome::AlreadyMaterializedLocally)
    );
    assert_eq!(
        adapter
            .applied_snapshot("session-attestation")
            .expect("locally materialized snapshot exists")
            .version(),
        snapshot.context_version
    );
}

#[test]
fn local_materialization_cannot_advance_attestation_to_applied() {
    let trusted = authority(7);
    let mut record =
        BoundDeliveryRecord::new(delivery_identity(), trusted.verifier()).expect("valid identity");
    record
        .mark_materialized_locally()
        .expect("local materialization is a valid state");
    assert_eq!(record.state(), BoundDeliveryState::MaterializedLocally);
    assert_eq!(
        record.verify_and_record_applied(
            attestation(&delivery_identity(), REGION, &authority(7)),
            REGION,
        ),
        Err(AttestationError::InvalidState)
    );
    assert_eq!(record.state(), BoundDeliveryState::MaterializedLocally);
}

#[test]
fn unauthorized_authority_signature_is_rejected_fail_closed() {
    let identity = delivery_identity();
    let signer = AttestationAuthority::new("attacker-controlled", [8; 32])
        .expect("attacker can construct its own authority");
    let verifier = authority(7);
    let proof = attestation(&identity, REGION, &signer);
    let mut record =
        BoundDeliveryRecord::new(identity, verifier.verifier()).expect("valid delivery identity");
    record.mark_received().expect("delivery can be received");
    record.mark_accepted().expect("delivery can be accepted");
    assert_eq!(
        record.verify_and_record_applied(proof, REGION),
        Err(AttestationError::InvalidAttestationSignature)
    );
    assert_eq!(record.state(), BoundDeliveryState::Accepted);
    assert!(record.applied_attestation().is_none());
}

#[test]
fn modified_managed_region_bytes_are_rejected_fail_closed() {
    let identity = delivery_identity();
    let signer = authority(7);
    let proof = attestation(&identity, REGION, &signer);
    let mut record = accepted_record(identity);
    assert_eq!(
        record.verify_and_record_applied(proof, b"tampered managed bytes"),
        Err(AttestationError::DigestMismatch)
    );
    assert_eq!(record.state(), BoundDeliveryState::Accepted);
    assert!(record.applied_attestation().is_none());
}

#[test]
fn authority_signed_identity_and_region_are_applied() {
    let identity = delivery_identity();
    let signer = authority(7);
    let proof = attestation(&identity, REGION, &signer);
    assert_eq!(proof.authority_id(), "authority-test");
    assert_eq!(proof.managed_region_digest(), managed_region_digest(REGION));
    let mut record = accepted_record(identity);
    assert_eq!(record.verify_and_record_applied(proof, REGION), Ok(()));
    assert_eq!(record.state(), BoundDeliveryState::Applied);
    assert!(record.applied_attestation().is_some());
}

#[test]
fn all_zero_authority_secret_is_rejected() {
    assert_eq!(
        AttestationAuthority::new("authority-test", [0; 32]).err(),
        Some(AttestationError::InvalidAuthority)
    );
}

#[test]
fn managed_region_digest_is_domain_separated_sha256_and_rejects_legacy_fnv1a() {
    let digest = managed_region_digest(REGION);
    assert_eq!(digest.len(), 64);
    assert!(digest
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    // Domain separation ensures the digest differs from bare SHA-256 of raw bytes.
    assert_eq!(
        agent_integration::verify_managed_region_digest("0123456789abcdef", REGION),
        Err(AttestationError::InvalidDigest)
    );
    assert_eq!(
        agent_integration::verify_managed_region_digest(&digest, REGION),
        Ok(())
    );
}
