//! Regression tests ensuring unvalidated JSON/serde deserialization cannot bypass
//! domain invariants across identifiers, scopes, aggregates, trust/taint, provenance,
//! authorization, canonical commit, conflict sets, and tool exchanges.

use memory_domain::*;
use serde_json::json;

#[cfg(feature = "dev-baseline")]
const TEST_DECISION_ISSUER: &str = I_DEV_BASELINE_ISSUER;
#[cfg(not(feature = "dev-baseline"))]
const TEST_DECISION_ISSUER: &str = "i-owner-proxy/prod-v1";

#[cfg(feature = "dev-baseline")]
const TEST_ATTESTOR_ISSUER: &str = I_DEV_BASELINE_ATTESTOR;
#[cfg(not(feature = "dev-baseline"))]
const TEST_ATTESTOR_ISSUER: &str = "i-attestor-proxy/prod-v1";

#[cfg(feature = "dev-baseline")]
const TEST_COMMIT_ISSUER: &str = DEV_BASELINE_ISSUER;
#[cfg(not(feature = "dev-baseline"))]
const TEST_COMMIT_ISSUER: &str = "d-owner-proxy/prod-v1";

#[test]
fn identifier_and_ref_serde_rejects_empty_whitespace_control_bidi_and_oversized() {
    let invalid_samples = [
        "".to_string(),
        "   ".to_string(),
        " leading".to_string(),
        "trailing ".to_string(),
        "has\nnewline".to_string(),
        "has\0nul".to_string(),
        "bidi\u{202E}spoof".to_string(),
        "x".repeat(257),
    ];

    for bad in &invalid_samples {
        let wire = serde_json::to_string(bad).unwrap();
        assert!(
            serde_json::from_str::<OpaqueId>(&wire).is_err(),
            "OpaqueId accepted {bad:?}"
        );
        assert!(
            serde_json::from_str::<IssuerId>(&wire).is_err(),
            "IssuerId accepted {bad:?}"
        );
        assert!(
            serde_json::from_str::<ClaimRef>(&wire).is_err(),
            "ClaimRef accepted {bad:?}"
        );
        assert!(
            serde_json::from_str::<ClaimRevisionRef>(&wire).is_err(),
            "ClaimRevisionRef accepted {bad:?}"
        );
        assert!(
            serde_json::from_str::<FactRef>(&wire).is_err(),
            "FactRef accepted {bad:?}"
        );
        assert!(
            serde_json::from_str::<FactRevisionRef>(&wire).is_err(),
            "FactRevisionRef accepted {bad:?}"
        );
        assert!(
            serde_json::from_str::<EvidenceRef>(&wire).is_err(),
            "EvidenceRef accepted {bad:?}"
        );
        assert!(
            serde_json::from_str::<ProvenanceRef>(&wire).is_err(),
            "ProvenanceRef accepted {bad:?}"
        );
        assert!(
            serde_json::from_str::<EntityRef>(&wire).is_err(),
            "EntityRef accepted {bad:?}"
        );
        assert!(
            serde_json::from_str::<EventRef>(&wire).is_err(),
            "EventRef accepted {bad:?}"
        );
        assert!(
            serde_json::from_str::<ExternalSourceRef>(&wire).is_err(),
            "ExternalSourceRef accepted {bad:?}"
        );
        assert!(
            serde_json::from_str::<MemoryRef>(&wire).is_err(),
            "MemoryRef accepted {bad:?}"
        );
        assert!(
            serde_json::from_str::<ConflictSetId>(&wire).is_err(),
            "ConflictSetId accepted {bad:?}"
        );
        assert!(
            serde_json::from_str::<CandidatePropositionId>(&wire).is_err(),
            "CandidatePropositionId accepted {bad:?}"
        );
        assert!(
            serde_json::from_str::<SupersedesId>(&wire).is_err(),
            "SupersedesId accepted {bad:?}"
        );
    }
}

#[test]
fn scope_ref_serde_blocks_empty_fields_and_unknown_fields() {
    assert!(serde_json::from_value::<ScopeRef>(json!({
        "scope_id": "",
        "scope_kind": "User",
        "namespace_key": "user:1"
    }))
    .is_err());

    assert!(serde_json::from_value::<ScopeRef>(json!({
        "scope_id": "s1",
        "scope_kind": "User",
        "namespace_key": "   "
    }))
    .is_err());

    assert!(serde_json::from_value::<ScopeRef>(json!({
        "scope_id": "s1",
        "scope_kind": "User",
        "namespace_key": "user:1",
        "injected_privilege": true
    }))
    .is_err());

    let valid: ScopeRef = serde_json::from_value(json!({
        "scope_id": "s1",
        "scope_kind": "User",
        "namespace_key": "user:1"
    }))
    .unwrap();
    assert_eq!(valid.scope_id.as_str(), "s1");
}

#[test]
fn authorization_decision_data_serde_rejects_bad_fields_and_unknown_fields() {
    // Unknown field rejected
    assert!(serde_json::from_value::<AuthorizationDecisionData>(json!({
        "decision_id": "dec-1",
        "issuer": TEST_DECISION_ISSUER,
        "subject_digest": "a".repeat(64),
        "issued_at": "2026-01-01T00:00:00Z",
        "decision_kind": "approved",
        "extra": "forged"
    }))
    .is_err());

    // Year 0000 rejected
    assert!(serde_json::from_value::<AuthorizationDecisionData>(json!({
        "decision_id": "dec-1",
        "issuer": TEST_DECISION_ISSUER,
        "subject_digest": "a".repeat(64),
        "issued_at": "0000-01-01T00:00:00Z",
        "decision_kind": "approved"
    }))
    .is_err());

    // Non-23:59 leap second rejected
    assert!(serde_json::from_value::<AuthorizationDecisionData>(json!({
        "decision_id": "dec-1",
        "issuer": TEST_DECISION_ISSUER,
        "subject_digest": "a".repeat(64),
        "issued_at": "2026-06-30T12:00:60Z",
        "decision_kind": "approved"
    }))
    .is_err());

    // Empty fractional seconds rejected (RFC 3339 secfrac requires "." 1*DIGIT);
    // uses valid PascalCase decision_kind so rejection is strictly from issued_at.
    assert!(serde_json::from_value::<AuthorizationDecisionData>(json!({
        "decision_id": "dec-1",
        "issuer": TEST_DECISION_ISSUER,
        "subject_digest": "a".repeat(64),
        "issued_at": "2026-06-30T12:00:00.Z",
        "decision_kind": "Approved"
    }))
    .is_err());
}

#[test]
fn provenance_record_serde_rejects_invalid_and_never_escalates_unauthenticated_trust() {
    // Empty source_subject rejected
    assert!(serde_json::from_value::<ProvenanceRecord>(json!({
        "source_subject": "",
        "source_level": "UnauthenticatedExternal",
        "signature_status": "Verified",
        "signature_ref": "sig-1",
        "binding_kind": "Message",
        "binding_id": "msg-1",
        "content_digest": "a".repeat(64)
    }))
    .is_err());

    // Unknown field rejected
    assert!(serde_json::from_value::<ProvenanceRecord>(json!({
        "source_subject": "ext-1",
        "source_level": "UnauthenticatedExternal",
        "signature_status": "Verified",
        "signature_ref": "sig-1",
        "binding_kind": "Message",
        "binding_id": "msg-1",
        "content_digest": "a".repeat(64),
        "extra_field": 1
    }))
    .is_err());

    let unauth: ProvenanceRecord = serde_json::from_value(json!({
        "source_subject": "ext-1",
        "source_level": "UnauthenticatedExternal",
        "signature_status": "Verified",
        "signature_ref": "sig-1",
        "binding_kind": "Message",
        "binding_id": "msg-1",
        "content_digest": "a".repeat(64)
    }))
    .unwrap();
    assert_eq!(unauth.content_trust(), ContentTrust::Unverified);

    let unknown: ProvenanceRecord = serde_json::from_value(json!({
        "source_subject": "unk-1",
        "source_level": "Unknown",
        "signature_status": "Verified",
        "signature_ref": "sig-2",
        "binding_kind": "Message",
        "binding_id": "msg-2",
        "content_digest": "b".repeat(64)
    }))
    .unwrap();
    assert_eq!(unknown.content_trust(), ContentTrust::Unverified);
}

#[test]
fn forget_fence_generation_serde_and_numeric_order() {
    assert!(serde_json::from_str::<ForgetFenceGeneration>("\"00\"").is_err());
    assert!(serde_json::from_str::<ForgetFenceGeneration>("\"01\"").is_err());
    assert!(serde_json::from_str::<ForgetFenceGeneration>("\"-1\"").is_err());
    assert!(
        serde_json::from_str::<ForgetFenceGeneration>(&format!("\"{}\"", "9".repeat(40))).is_err()
    );

    let g2: ForgetFenceGeneration = serde_json::from_str("\"2\"").unwrap();
    let g10: ForgetFenceGeneration = serde_json::from_str("\"10\"").unwrap();
    assert!(g2 < g10, "numeric ordering must place 2 before 10");
    assert_eq!(g2.checked_next().unwrap().as_str(), "3");
}

#[test]
fn fact_revision_serde_blocks_pending_and_denied_authorization() {
    let valid_attestor = json!({
        "attestation_id": "att-1",
        "issuer": TEST_ATTESTOR_ISSUER,
        "subject_digest": "a".repeat(64),
        "issued_at": "2026-01-01T00:00:00Z"
    });
    let approved_auth = json!({
        "decision_id": "dec-1",
        "issuer": TEST_DECISION_ISSUER,
        "subject_digest": "b".repeat(64),
        "issued_at": "2026-01-01T00:00:00Z",
        "decision_kind": "Approved"
    });
    let denied_auth = json!({
        "decision_id": "dec-2",
        "issuer": TEST_DECISION_ISSUER,
        "subject_digest": "b".repeat(64),
        "issued_at": "2026-01-01T00:00:00Z",
        "decision_kind": "Denied"
    });
    let valid_commit = json!({
        "commit_id": "c-1",
        "issuer": TEST_COMMIT_ISSUER,
        "subject_digest": "c".repeat(64),
        "issued_at": "2026-01-01T00:00:00Z"
    });

    let base = json!({
        "fact_ref": "f-1",
        "revision_ref": "fr-1",
        "parent_revision_ref": null,
        "claim_revision_refs": ["cr-1"],
        "evidence_refs": ["ev-1"],
        "provenance_refs": ["prov-1"],
        "scope_ref": {
            "scope_id": "s1",
            "scope_kind": "User",
            "namespace_key": "user:s1"
        },
        "attestor_ref": valid_attestor,
        "authorization_decision_ref": approved_auth,
        "attestation_method_id": "review",
        "attestation_method_version": "1.0",
        "outcome": "Attested",
        "rationale": "verified",
        "canonical_commit_ref": valid_commit,
        "correction_or_revocation_reason": null
    });

    assert!(serde_json::from_value::<FactRevision>(base.clone()).is_ok());

    let mut with_pending_attestor = base.clone();
    with_pending_attestor["attestor_ref"] = json!(null);
    assert!(serde_json::from_value::<FactRevision>(with_pending_attestor).is_err());

    let mut with_denied_auth = base.clone();
    with_denied_auth["authorization_decision_ref"] = denied_auth;
    assert!(serde_json::from_value::<FactRevision>(with_denied_auth).is_err());

    let mut with_pending_commit = base.clone();
    with_pending_commit["canonical_commit_ref"] = json!(null);
    assert!(serde_json::from_value::<FactRevision>(with_pending_commit).is_err());
}

#[test]
fn taint_set_derived_from_empty_fails_closed() {
    let empty = TaintSet::derived_from([]);
    assert!(empty.is_tainted());
    assert!(empty.is_untrusted_source());
    assert!(empty.is_derived_from_untrusted());
    assert!(empty.require_untainted().is_err());
}

#[test]
fn verified_authorization_proof_and_provenance_require_policy() {
    let policy = TrustedIssuerPolicy::new()
        .allow(IssuerId::new("i-owner-proxy/prod-v1").unwrap())
        .unwrap();

    let empty_policy = TrustedIssuerPolicy::new();
    let prod_data = AuthorizationDecisionData::new(
        OpaqueId::new("dec-prod").unwrap(),
        IssuerId::new("i-owner-proxy/prod-v1").unwrap(),
        OpaqueId::new("a".repeat(64)).unwrap(),
        "2026-01-01T00:00:00Z".into(),
        AuthorizationDecisionKind::Approved,
    );
    let now = "2026-01-01T00:05:00Z";
    let exp = Some("2026-01-02T00:00:00Z");
    #[cfg(not(feature = "dev-baseline"))]
    {
        let data = prod_data.unwrap();
        let ref_val = AuthorizationDecisionRef::from_issued_data(data).unwrap();
        assert!(VerifiedAuthorizationProof::verify_against_policy(
            &ref_val,
            &empty_policy,
            exp,
            now
        )
        .is_err());
        let proof =
            VerifiedAuthorizationProof::verify_against_policy(&ref_val, &policy, exp, now).unwrap();
        assert_eq!(proof.decision_id().as_str(), "dec-prod");
    }
    #[cfg(feature = "dev-baseline")]
    {
        assert!(prod_data.is_err());
        let dev_policy = TrustedIssuerPolicy::dev_baseline_decision();
        let data = AuthorizationDecisionData::new(
            OpaqueId::new("dec-dev").unwrap(),
            IssuerId::new(I_DEV_BASELINE_ISSUER).unwrap(),
            OpaqueId::new("a".repeat(64)).unwrap(),
            "2026-01-01T00:00:00Z".into(),
            AuthorizationDecisionKind::Approved,
        )
        .unwrap();
        let ref_val = AuthorizationDecisionRef::from_issued_data(data).unwrap();
        assert!(VerifiedAuthorizationProof::verify_against_policy(
            &ref_val,
            &empty_policy,
            exp,
            now
        )
        .is_err());
        let proof =
            VerifiedAuthorizationProof::verify_against_policy(&ref_val, &dev_policy, exp, now)
                .unwrap();
        assert_eq!(proof.decision_id().as_str(), "dec-dev");
        let _ = policy;
    }
}

#[test]
fn tool_exchange_rejects_deep_json_and_unknown_fields() {
    use memory_domain::conversation::ToolCall;
    let mut nested = json!("leaf");
    for _ in 0..40 {
        nested = json!({ "a": nested });
    }
    assert!(ToolCall::new("c1".into(), "search".into(), nested).is_err());

    assert!(serde_json::from_value::<ToolCall>(json!({
        "call_id": "c1",
        "tool_name": "search",
        "arguments": {},
        "unexpected": true
    }))
    .is_err());
}
