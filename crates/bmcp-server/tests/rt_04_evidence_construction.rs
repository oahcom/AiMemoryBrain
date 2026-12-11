//! RT-04: evidence construction cannot be forged.
//!
//! Why runtime rejection plus real-compilation probes, not doctests: the gate
//! lives outside `memory-runtime`, so the `compile_fail` doctests on
//! `ForgetFenceEvidence` / `CommitEvidence` never run under `cargo test -p
//! bmcp-protocol`. The probes below are real `rustc` invocations against the
//! workspace rlibs, and every runtime assertion goes through the public
//! verification entrance rather than a structure literal.

mod support;

use memory_authorization::forget_fence::{FenceOperation, ForgetFenceState};
use memory_authorization::{
    issue_for_test as issue_authorization_for_test, AuthorizationEvidence, AuthorizationOperation,
    PermissionEpoch,
};
use memory_domain::{OpaqueId, ScopeKind, ScopeRef};
use memory_runtime::{
    issue_commit_for_test, issue_fence_for_test, issue_fence_for_test_state, CommitEvidence,
    CommitEvidenceError, EvidenceVerificationError, ForgetFenceEvidence, VerifiedReadAuthority,
};

const EPOCH: u64 = 7;
const FENCE: u64 = 20;
const COMMIT: u64 = 100;

const EXTERNS: &[&str] = &[
    "memory_runtime",
    "memory_storage_sqlite",
    "memory_authorization",
    "memory_domain",
    "serde_json",
];

// ---------------------------------------------------------------------------
// Construction is impossible outside the minting entrances (compiler-proven).
// ---------------------------------------------------------------------------

#[test]
fn harness_runs_rustc_and_rejects_a_broken_snippet() {
    support::self_check(EXTERNS);
}

#[test]
fn struct_literals_cannot_construct_either_evidence_type() {
    support::rejects(
        "use memory_runtime::ForgetFenceEvidence;\n\
         pub fn forge() -> ForgetFenceEvidence {\n\
             ForgetFenceEvidence {\n\
                 resource: todo!(),\n\
                 operation: todo!(),\n\
                 permission_epoch: todo!(),\n\
                 observed_commit: 1,\n\
                 state: todo!(),\n\
             }\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "use memory_runtime::CommitEvidence;\n\
         pub fn forge() -> CommitEvidence {\n\
             CommitEvidence {\n\
                 memory_id: todo!(),\n\
                 commit_id: todo!(),\n\
                 idempotency_key: String::new(),\n\
                 principal: todo!(),\n\
                 tenant: todo!(),\n\
                 scopes: Vec::new(),\n\
                 operation: todo!(),\n\
                 permission_epoch: todo!(),\n\
                 observed_fence: 0,\n\
                 canonical_commit: 1,\n\
             }\n\
         }\n",
        EXTERNS,
    );
}

#[test]
fn untrusted_json_cannot_deserialize_evidence() {
    // `Deserialize` is deliberately absent: deriving it would let any
    // `serde_json::from_str` reproduce a structurally valid evidence value.
    support::rejects(
        "pub fn forge(raw: &str) -> memory_runtime::CommitEvidence {\n\
             serde_json::from_str(raw).unwrap()\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn forge(raw: &str) -> memory_runtime::ForgetFenceEvidence {\n\
             serde_json::from_str(raw).unwrap()\n\
         }\n",
        EXTERNS,
    );
    // Harness control: the same call shape compiles for a Deserialize type.
    support::accepts(
        "pub fn ok(raw: &str) -> serde_json::Value {\n\
             serde_json::from_str(raw).unwrap()\n\
         }\n",
        EXTERNS,
    );
}

#[test]
fn no_unchecked_or_numeric_evidence_constructors_exist() {
    for source in [
        "pub fn forge() -> memory_runtime::CommitEvidence {\n\
             memory_runtime::CommitEvidence::new_unchecked()\n\
         }\n",
        "pub fn forge() -> memory_runtime::ForgetFenceEvidence {\n\
             memory_runtime::ForgetFenceEvidence::new_unchecked()\n\
         }\n",
        "pub fn forge() -> memory_runtime::CommitEvidence {\n\
             memory_runtime::CommitEvidence::from(1u64)\n\
         }\n",
        "pub fn forge() -> memory_runtime::ForgetFenceEvidence {\n\
             memory_runtime::ForgetFenceEvidence::from(1u64)\n\
         }\n",
    ] {
        support::rejects(source, EXTERNS);
    }
    // The minting entrances themselves stay reachable through the test-fixture
    // feature; otherwise every probe below would be vacuous.
    support::accepts(
        "pub fn mint() -> Result<memory_runtime::ForgetFenceEvidence, memory_runtime::ForgetFenceEvidenceError> {\n\
             memory_runtime::issue_fence_for_test(\n\
                 memory_authorization::AuthorizationResourceRef::new(\"memory-a\").unwrap(),\n\
                 memory_authorization::forget_fence::FenceOperation::Read,\n\
                 memory_authorization::PermissionEpoch::new(1),\n\
                 10,\n\
             )\n\
         }\n",
        EXTERNS,
    );
}

#[test]
fn the_two_same_named_forget_fence_evidence_types_cannot_impersonate() {
    // `memory-runtime::ForgetFenceEvidence` is a private-field authorization
    // witness; `memory-storage-sqlite::ForgetFenceEvidence` is a public
    // D-minted number triple. Assigning one where the other is expected must
    // never compile, in either direction.
    support::rejects(
        "pub fn forge() -> memory_runtime::ForgetFenceEvidence {\n\
             memory_storage_sqlite::authority::ForgetFenceEvidence {\n\
                 d_fence_generation: 1,\n\
                 d_commit_cursor: 2,\n\
                 i_permission_epoch: 3,\n\
             }\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn forge(evidence: memory_runtime::ForgetFenceEvidence)\n\
             -> memory_storage_sqlite::authority::ForgetFenceEvidence {\n\
             evidence\n\
         }\n",
        EXTERNS,
    );
    // Control: each type is nameable and its own accessors compile.
    support::accepts(
        "pub fn ok(a: memory_storage_sqlite::authority::ForgetFenceEvidence) -> u64 {\n\
             a.d_fence_generation\n\
         }\n",
        EXTERNS,
    );
}

#[test]
fn authorization_evidence_cannot_be_forged_outside_its_issuer() {
    support::rejects(
        "use memory_authorization::{AuthorizationEvidence, PermissionEpoch};\n\
         pub fn forge() -> AuthorizationEvidence {\n\
             AuthorizationEvidence {\n\
                 principal: todo!(),\n\
                 tenant: todo!(),\n\
                 scopes: Vec::new(),\n\
                 operation: todo!(),\n\
                 permission_epoch: PermissionEpoch::new(1),\n\
             }\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn forge(raw: &str) -> memory_authorization::AuthorizationEvidence {\n\
             serde_json::from_str(raw).unwrap()\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn forge() -> memory_authorization::AuthorizationEvidence {\n\
             memory_authorization::AuthorizationEvidence::new_unchecked(1)\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn forge() -> memory_authorization::AuthorizationEvidence {\n\
             memory_authorization::AuthorizationEvidence::from(1u64)\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn forge() -> Result<memory_authorization::AuthorizationEvidence, _> {\n\
             memory_authorization::AuthorizationEvidence::try_from(1u64)\n\
         }\n",
        EXTERNS,
    );
    support::accepts(
        "use memory_authorization::{AuthorizationEvidence, AuthorizationEvidenceError,\n\
                                    AuthorizationOperation, PermissionEpoch, issue_for_test};\n\
         use memory_domain::{OpaqueId, ScopeKind, ScopeRef};\n\
         pub fn mint() -> Result<AuthorizationEvidence, AuthorizationEvidenceError> {\n\
             issue_for_test(\n\
                 \"principal-a\",\n\
                 \"tenant-a\",\n\
                 vec![ScopeRef {\n\
                     scope_id: OpaqueId::new(\"scope-a\").unwrap(),\n\
                     scope_kind: ScopeKind::User,\n\
                     namespace_key: \"user\".to_owned(),\n\
                 }],\n\
                 AuthorizationOperation::MemoryReadVersion,\n\
                 PermissionEpoch::new(1),\n\
             )\n\
         }\n",
        EXTERNS,
    );
}

#[test]
fn all_authority_evidence_types_reject_serde_round_trips() {
    support::rejects(
        "pub fn serialize(value: &memory_runtime::ForgetFenceEvidence) -> String {\n\
             serde_json::to_string(value).unwrap()\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn serialize(value: &memory_runtime::CommitEvidence) -> String {\n\
             serde_json::to_string(value).unwrap()\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn serialize(value: &memory_authorization::AuthorizationEvidence) -> String {\n\
             serde_json::to_string(value).unwrap()\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn deserialize(raw: &str) -> memory_runtime::ForgetFenceEvidence {\n\
             serde_json::from_str(raw).unwrap()\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn deserialize(raw: &str) -> memory_runtime::CommitEvidence {\n\
             serde_json::from_str(raw).unwrap()\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn deserialize(raw: &str) -> memory_authorization::AuthorizationEvidence {\n\
             serde_json::from_str(raw).unwrap()\n\
         }\n",
        EXTERNS,
    );
    support::accepts(
        "pub fn round_trip(raw: &str) -> String {\n\
             let value: serde_json::Value = serde_json::from_str(raw).unwrap();\n\
             serde_json::to_string(&value).unwrap()\n\
         }\n",
        EXTERNS,
    );
}

// ---------------------------------------------------------------------------
// Tampering with any minted dimension is rejected by the verification gate.
// ---------------------------------------------------------------------------

fn scope(id: &str) -> ScopeRef {
    ScopeRef {
        scope_id: OpaqueId::new(id).expect("valid scope id"),
        scope_kind: ScopeKind::User,
        namespace_key: "user".to_owned(),
    }
}

fn authorization(epoch: u64) -> AuthorizationEvidence {
    issue_authorization_for_test(
        "alice",
        "tenant-a",
        vec![scope("scope-a")],
        AuthorizationOperation::MemoryWriteVersion,
        PermissionEpoch::new(epoch),
    )
    .expect("valid authorization evidence")
}

fn fence(epoch: u64, operation: FenceOperation, observed_commit: u64) -> ForgetFenceEvidence {
    issue_fence_for_test(
        memory_authorization::AuthorizationResourceRef::new("memory-a").expect("valid resource"),
        operation,
        PermissionEpoch::new(epoch),
        observed_commit,
    )
    .expect("valid fence evidence")
}

fn commit(
    principal: &str,
    tenant: &str,
    scope_id: &str,
    operation: AuthorizationOperation,
    epoch: u64,
    observed_fence: u64,
    canonical_commit: u64,
) -> CommitEvidence {
    issue_commit_for_test(
        "memory-a",
        "version-a",
        "idempotency-a",
        principal,
        tenant,
        vec![scope(scope_id)],
        operation,
        PermissionEpoch::new(epoch),
        observed_fence,
        canonical_commit,
    )
    .expect("valid commit evidence")
}

fn baseline_commit() -> CommitEvidence {
    commit(
        "alice",
        "tenant-a",
        "scope-a",
        AuthorizationOperation::MemoryWriteVersion,
        EPOCH,
        FENCE,
        COMMIT,
    )
}

#[test]
fn an_untampered_triple_is_accepted() {
    // Positive control: the negative cases below must not pass because
    // verification rejects everything.
    let authority = VerifiedReadAuthority::verify(
        &authorization(EPOCH),
        &fence(EPOCH, FenceOperation::Write, FENCE),
        &baseline_commit(),
    );
    assert!(
        authority.is_ok(),
        "baseline triple must verify: {authority:?}"
    );
}

#[test]
fn a_tampered_epoch_is_rejected_as_expired() {
    assert_eq!(
        VerifiedReadAuthority::verify(
            &authorization(EPOCH),
            &fence(EPOCH + 1, FenceOperation::Write, FENCE),
            &commit(
                "alice",
                "tenant-a",
                "scope-a",
                AuthorizationOperation::MemoryWriteVersion,
                EPOCH + 1,
                FENCE,
                COMMIT,
            ),
        ),
        Err(EvidenceVerificationError::EpochExpired),
        "a stale authorization must fail as expiry, not as a generic mismatch"
    );

    // A same-height but different epoch is a mismatch, not an expiry; the two
    // error codes must stay distinguishable.
    assert_eq!(
        VerifiedReadAuthority::verify(
            &authorization(EPOCH),
            &fence(EPOCH + 1, FenceOperation::Write, FENCE),
            &baseline_commit(),
        ),
        Err(EvidenceVerificationError::PermissionEpochMismatch)
    );
}

#[test]
fn tampered_identity_dimensions_are_rejected_individually() {
    assert_eq!(
        VerifiedReadAuthority::verify(
            &authorization(EPOCH),
            &fence(EPOCH, FenceOperation::Write, FENCE),
            &commit(
                "bob",
                "tenant-a",
                "scope-a",
                AuthorizationOperation::MemoryWriteVersion,
                EPOCH,
                FENCE,
                COMMIT,
            ),
        ),
        Err(EvidenceVerificationError::PrincipalMismatch)
    );
    assert_eq!(
        VerifiedReadAuthority::verify(
            &authorization(EPOCH),
            &fence(EPOCH, FenceOperation::Write, FENCE),
            &commit(
                "alice",
                "tenant-b",
                "scope-a",
                AuthorizationOperation::MemoryWriteVersion,
                EPOCH,
                FENCE,
                COMMIT,
            ),
        ),
        Err(EvidenceVerificationError::TenantMismatch)
    );
    assert_eq!(
        VerifiedReadAuthority::verify(
            &authorization(EPOCH),
            &fence(EPOCH, FenceOperation::Write, FENCE),
            &commit(
                "alice",
                "tenant-a",
                "scope-b",
                AuthorizationOperation::MemoryWriteVersion,
                EPOCH,
                FENCE,
                COMMIT,
            ),
        ),
        Err(EvidenceVerificationError::ScopeMismatch)
    );
    // Operation tamper: the fence must flip with the commit, otherwise the
    // operation check and the fence-operation check disagree.
    assert_eq!(
        VerifiedReadAuthority::verify(
            &authorization(EPOCH),
            &fence(EPOCH, FenceOperation::Read, FENCE),
            &commit(
                "alice",
                "tenant-a",
                "scope-a",
                AuthorizationOperation::MemoryReadVersion,
                EPOCH,
                FENCE,
                COMMIT,
            ),
        ),
        Err(EvidenceVerificationError::OperationMismatch)
    );
}

#[test]
fn tampered_cursor_and_canonical_commit_are_rejected() {
    // Fence cursor ahead of the canonical commit: the commit cannot be older
    // than the fence it claims to observe.
    assert_eq!(
        VerifiedReadAuthority::verify(
            &authorization(EPOCH),
            &fence(EPOCH, FenceOperation::Write, FENCE),
            &commit(
                "alice",
                "tenant-a",
                "scope-a",
                AuthorizationOperation::MemoryWriteVersion,
                EPOCH,
                FENCE,
                1,
            ),
        ),
        Err(EvidenceVerificationError::CommitBehindFence)
    );

    // A zero canonical cursor can never be minted in the first place.
    assert_eq!(
        issue_commit_for_test(
            "memory-a",
            "version-a",
            "idempotency-a",
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryWriteVersion,
            PermissionEpoch::new(EPOCH),
            FENCE,
            0,
        ),
        Err(CommitEvidenceError::InvalidCommitCursor)
    );

    // An empty idempotency key (the receipt digest dimension) is refused.
    assert_eq!(
        issue_commit_for_test(
            "memory-a",
            "version-a",
            "   ",
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryWriteVersion,
            PermissionEpoch::new(EPOCH),
            FENCE,
            COMMIT,
        ),
        Err(CommitEvidenceError::InvalidReceipt)
    );

    // Empty scope set is refused rather than minted as "unscoped".
    assert_eq!(
        issue_commit_for_test(
            "memory-a",
            "version-a",
            "idempotency-a",
            "alice",
            "tenant-a",
            Vec::new(),
            AuthorizationOperation::MemoryWriteVersion,
            PermissionEpoch::new(EPOCH),
            FENCE,
            COMMIT,
        ),
        Err(CommitEvidenceError::EmptyScope)
    );
}

#[test]
fn tampered_fence_state_is_rejected() {
    let state = |state: ForgetFenceState| {
        issue_fence_for_test_state(
            memory_authorization::AuthorizationResourceRef::new("memory-a")
                .expect("valid resource"),
            FenceOperation::Write,
            PermissionEpoch::new(EPOCH),
            FENCE,
            state,
        )
    };

    assert_eq!(
        VerifiedReadAuthority::verify(
            &authorization(EPOCH),
            &state(ForgetFenceState::Active),
            &baseline_commit(),
        ),
        Err(EvidenceVerificationError::FenceBlocked)
    );
    assert_eq!(
        VerifiedReadAuthority::verify(
            &authorization(EPOCH),
            &state(ForgetFenceState::Unknown),
            &baseline_commit(),
        ),
        Err(EvidenceVerificationError::UnknownField)
    );
}

#[test]
fn rt04_evidence_construction_rejected() {
    // CommitEvidenceReceipt is storage receipt data, not authoritative
    // Evidence. It must not cross the serde boundary as a trusted object.
    support::rejects(
        "pub fn serialize(value: &memory_runtime::evidence::CommitEvidenceReceipt) -> String {\n\
             serde_json::to_string(value).unwrap()\n\
         }\n",
        EXTERNS,
    );

    support::rejects(
        "pub fn deserialize(raw: &str) -> memory_runtime::evidence::CommitEvidenceReceipt {\n\
             serde_json::from_str(raw).unwrap()\n\
         }\n",
        EXTERNS,
    );

    // Receipt data cannot be implicitly promoted to CommitEvidence.
    support::rejects(
        "pub fn forge(\n\
             receipt: memory_runtime::evidence::CommitEvidenceReceipt\n\
         ) -> memory_runtime::CommitEvidence {\n\
             receipt\n\
         }\n",
        EXTERNS,
    );

    // Struct literal construction remains inaccessible.
    support::rejects(
        "pub fn forge() -> memory_runtime::ForgetFenceEvidence {\n\
             memory_runtime::ForgetFenceEvidence {\n\
                 resource: todo!(),\n\
                 operation: todo!(),\n\
                 permission_epoch: todo!(),\n\
                 observed_commit: 1,\n\
                 state: todo!(),\n\
             }\n\
         }\n",
        EXTERNS,
    );

    support::rejects(
        "pub fn forge() -> memory_runtime::CommitEvidence {\n\
             memory_runtime::CommitEvidence {\n\
                 memory_id: todo!(),\n\
                 commit_id: todo!(),\n\
                 idempotency_key: String::new(),\n\
                 principal: todo!(),\n\
                 tenant: todo!(),\n\
                 scopes: Vec::new(),\n\
                 operation: todo!(),\n\
                 permission_epoch: todo!(),\n\
                 observed_fence: 0,\n\
                 canonical_commit: 1,\n\
             }\n\
         }\n",
        EXTERNS,
    );

    // External deserialization is not an evidence issuer.
    support::rejects(
        "pub fn forge(raw: &str) -> memory_runtime::CommitEvidence {\n\
             serde_json::from_str(raw).unwrap()\n\
         }\n",
        EXTERNS,
    );

    // No unchecked or numeric constructors.
    for source in [
        "pub fn forge() -> memory_runtime::CommitEvidence {\n\
             memory_runtime::CommitEvidence::new_unchecked()\n\
         }\n",
        "pub fn forge() -> memory_runtime::ForgetFenceEvidence {\n\
             memory_runtime::ForgetFenceEvidence::new_unchecked()\n\
         }\n",
        "pub fn forge() -> memory_runtime::CommitEvidence {\n\
             memory_runtime::CommitEvidence::from(1u64)\n\
         }\n",
        "pub fn forge() -> memory_runtime::ForgetFenceEvidence {\n\
             memory_runtime::ForgetFenceEvidence::from(1u64)\n\
         }\n",
    ] {
        support::rejects(source, EXTERNS);
    }

    // The two distinct ForgetFenceEvidence types cannot impersonate each
    // other across the runtime/storage boundary.
    support::rejects(
        "pub fn forge() -> memory_runtime::ForgetFenceEvidence {\n\
             memory_storage_sqlite::authority::ForgetFenceEvidence {\n\
                 d_fence_generation: 1,\n\
                 d_commit_cursor: 2,\n\
                 i_permission_epoch: 3,\n\
             }\n\
         }\n",
        EXTERNS,
    );

    support::rejects(
        "pub fn forge(value: memory_runtime::ForgetFenceEvidence)\n\
             -> memory_storage_sqlite::authority::ForgetFenceEvidence {\n\
             value\n\
         }\n",
        EXTERNS,
    );

    support::rejects(
        "pub fn forge() -> memory_authorization::AuthorizationEvidence {\n\
             memory_authorization::AuthorizationEvidence {\n\
                 principal: todo!(),\n\
                 tenant: todo!(),\n\
                 scopes: Vec::new(),\n\
                 operation: todo!(),\n\
                 permission_epoch: memory_authorization::PermissionEpoch::new(1),\n\
             }\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn serialize(value: &memory_authorization::AuthorizationEvidence) -> String {\n\
             serde_json::to_string(value).unwrap()\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn deserialize(raw: &str) -> memory_authorization::AuthorizationEvidence {\n\
             serde_json::from_str(raw).unwrap()\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn forge() -> memory_authorization::AuthorizationEvidence {\n\
             memory_authorization::AuthorizationEvidence::new_unchecked(1)\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn forge() -> memory_authorization::AuthorizationEvidence {\n\
             memory_authorization::AuthorizationEvidence::from(1u64)\n\
         }\n",
        EXTERNS,
    );
    support::rejects(
        "pub fn forge() -> Result<memory_authorization::AuthorizationEvidence, _> {\n\
             memory_authorization::AuthorizationEvidence::try_from(1u64)\n\
         }\n",
        EXTERNS,
    );

    println!("RT04_EVIDENCE_CONSTRUCTION_REJECTED");
}
