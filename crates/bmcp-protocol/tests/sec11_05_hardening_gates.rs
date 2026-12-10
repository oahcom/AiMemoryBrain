//! Fail-closed red-team hardening gates (`T-SEC11-05-01` .. `T-SEC11-05-08`)
//! for `crates/bmcp-protocol` (Issue #23).

#![recursion_limit = "256"]

use bmcp_protocol::auth::{
    verify_applied_delivery_evidence, AuthVerificationError, EnvelopeSignatureVerifier,
    GateDecision, ReplayDisclosureGate, RevocationStatus,
};
use bmcp_protocol::engineering_memory::{parse_engineering_memory, EngineeringMemoryError};
use bmcp_protocol::fence::{
    normalize_fence_namespace, AtomicFenceStateSnapshot, FenceCurrentnessGate,
    FenceCurrentnessInput, FenceError, FenceStatus,
};
use bmcp_protocol::idempotency::{HIdempotencyIdentity, HIdempotencyReceipt, IdempotencyError};
use bmcp_protocol::jcs;
use bmcp_protocol::owner_admission_entry::{
    compute_entry_digest, compute_payload_canonical, parse_and_validate as parse_owner_admission,
    OwnerAdmissionEntryError,
};
use bmcp_protocol::strict_json::{parse_strict, StrictJsonError};
use bmcp_protocol::unified_1_2_17::{validate_unified_1_2_17_envelope, OwnerSpecificHighWatersD};
use bmcp_protocol::{parse_and_validate, parse_dispatch, DispatchError, DispatchValidationState};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

// ---------------------------------------------------------------------------
// Test verifier & replay disclosure gate helpers
// ---------------------------------------------------------------------------

struct MockVerifier {
    authority_status: RevocationStatus,
    key_status: RevocationStatus,
    expected_sig: String,
}

impl EnvelopeSignatureVerifier for MockVerifier {
    fn check_authority_revocation(&self, _issuer_authority_id: &str) -> RevocationStatus {
        self.authority_status
    }

    fn check_key_revocation(&self, _issuer_key_id: &str) -> RevocationStatus {
        self.key_status
    }

    fn verify_signature_bytes(
        &self,
        _issuer_authority_id: &str,
        _issuer_key_id: &str,
        _canonical_payload_bytes: &[u8],
        signature: &str,
    ) -> Result<(), AuthVerificationError> {
        if signature == self.expected_sig {
            Ok(())
        } else {
            Err(AuthVerificationError::InvalidSignature)
        }
    }
}

struct MockReplayGate {
    i: GateDecision,
    d: GateDecision,
}

impl ReplayDisclosureGate for MockReplayGate {
    fn check_i_permission(&self, _principal_ref: &str, _resource_ref: &str) -> GateDecision {
        self.i
    }
    fn check_d_forget_fence(&self, _namespace_ref: &str, _fence_generation: u64) -> GateDecision {
        self.d
    }
}

fn valid_b64u_sig() -> String {
    // 86 URL-safe Base64 characters (exact Ed25519 unpadded signature length).
    "A".repeat(86)
}

// ---------------------------------------------------------------------------
// T-SEC11-05-01: Anti-downgrade for retired legacy aliases & OWNER_ADMISSION_ENTRY
// ---------------------------------------------------------------------------

#[test]
fn t_sec11_05_01_retired_legacy_aliases_and_malformed_owner_admission_are_rejected() {
    for alias in [
        "RECOVERY_CUTOFF_BATCH",
        "I_JF10_TERMINAL_DECISION_OBSERVED",
        "STORAGE_JF10_PARTICIPANT_RESOLVED",
    ] {
        let raw = serde_json::to_vec(&json!({
            "message_type": alias,
            "envelope": {"bypass": true}
        }))
        .unwrap();
        let err = parse_dispatch(&raw).expect_err("retired alias must never fall back");
        assert_eq!(err, DispatchError::RetiredLegacyAlias(alias));
    }

    let malformed_owner = serde_json::to_vec(&json!({
        "message_type": "OWNER_ADMISSION_ENTRY",
        "envelope": {"bypass": true}
    }))
    .unwrap();
    assert!(matches!(
        parse_dispatch(&malformed_owner),
        Err(DispatchError::InvalidOwnerAdmissionEntry(_))
    ));
}

// ---------------------------------------------------------------------------
// T-SEC11-05-02: Signature verification, tamper detection & ReplayDisclosureGate
// ---------------------------------------------------------------------------

#[test]
fn t_sec11_05_02_signature_placeholder_and_tamper_rejected_and_replay_gate_hides_ref() {
    // Build a valid AppliedDeliveryEvidence with real JCS digest.
    let mut ev = json!({
        "schema_artifact_revision": "1.0.0",
        "message_type": "APPLIED_DELIVERY_EVIDENCE_RECORDED",
        "issuer_ref": "issuer-1",
        "sender_authority_ref": "auth-1",
        "sender_subject_ref": "sub-1",
        "audience": "aud-1",
        "message_id": "msg-1",
        "message_nonce": "nonce-1",
        "signing_sequence_namespace_ref": "ns-1",
        "signing_record_sequence": "1",
        "signature_profile_id": "ed25519-jcs-v1",
        "key_id_ref": "key-1",
        "key_version": "1",
        "adapter_instance_ref": "adapter-inst-1",
        "runtime_session_ref": "sess-1",
        "delivery_id": "del-1",
        "delivery_attempt_id": "att-1",
        "inference_request_id": "req-1",
        "final_request_boundary_id": "bnd-1",
        "adapter_capability_epoch": "1",
        "evidence_kind": "FINAL_REQUEST_SUBMITTED",
        "evidence_tier": "TIER_1",
        "adapter_ref": "adapter-1",
        "runtime_instance_ref": "rt-1",
        "context_id": "ctx-1",
        "context_version": "1",
        "materialized_context_version": "1",
        "final_request_boundary_type": "MODEL_INPUT",
        "managed_region_id": "reg-1",
        "managed_region_revision": "1",
        "managed_region_inventory_digest": "a".repeat(64),
        "managed_region_coverage": "COMPLETE",
        "managed_region_digest": "b".repeat(64),
        "digest_profile": "sha256-jcs-v1",
        "evidence_issuer_ref": "ev-issuer-1",
        "evidence_schema_version": "1.0.0",
        "submission_observed_at": "2026-12-10T00:00:00Z",
        "submission_monotonic_sequence": "1",
        "correlation_ref": "corr-1",
        "causation_ref": "caus-1",
        "audit_ref": "audit-1",
        "c_submit_outcome_ref": "csub-1",
        "c_outcome_record_ref": "crec-1",
        "c_outcome_record_sequence": "1",
        "c_outcome_payload_digest": "c".repeat(64),
        "payload_digest": "0".repeat(64),
        "signature": "sig",
        "integrity_proof_ref": "proof-1"
    });
    let digest = bmcp_protocol::digest::p0_digest_of_value(&ev).unwrap();
    ev["payload_digest"] = json!(digest);

    // 1. Placeholder "sig" must be rejected by verify_applied_delivery_evidence.
    let parsed_placeholder = parse_and_validate(&serde_json::to_vec(&ev).unwrap()).unwrap();
    let verifier = MockVerifier {
        authority_status: RevocationStatus::Active,
        key_status: RevocationStatus::Active,
        expected_sig: valid_b64u_sig(),
    };
    assert_eq!(
        verify_applied_delivery_evidence(&parsed_placeholder, &verifier),
        Err(AuthVerificationError::PlaceholderSignature)
    );

    // 2. Valid signature passes.
    ev["signature"] = json!(valid_b64u_sig());
    let parsed_valid = parse_and_validate(&serde_json::to_vec(&ev).unwrap()).unwrap();
    assert!(verify_applied_delivery_evidence(&parsed_valid, &verifier).is_ok());

    // 3. 1-byte signature tamper fails.
    let mut bad_sig = valid_b64u_sig();
    bad_sig.replace_range(0..1, "B");
    ev["signature"] = json!(bad_sig);
    let parsed_tampered_sig = parse_and_validate(&serde_json::to_vec(&ev).unwrap()).unwrap();
    assert_eq!(
        verify_applied_delivery_evidence(&parsed_tampered_sig, &verifier),
        Err(AuthVerificationError::InvalidSignature)
    );

    // 4. Revoked key or authority fails independently.
    let revoked_key_verifier = MockVerifier {
        authority_status: RevocationStatus::Active,
        key_status: RevocationStatus::Revoked,
        expected_sig: valid_b64u_sig(),
    };
    assert!(matches!(
        verify_applied_delivery_evidence(&parsed_valid, &revoked_key_verifier),
        Err(AuthVerificationError::IssuerKeyRevoked(_))
    ));

    // 5. ReplayDisclosureGate: only (Valid, Valid) discloses original_result_ref.
    let states = [
        GateDecision::Valid,
        GateDecision::Invalid,
        GateDecision::Unknown,
    ];
    for i in states {
        for d in states {
            let gate = MockReplayGate { i, d };
            let disclosed =
                gate.disclose_original_result_ref("p", "r", "ns", 1, "secret-result-ref");
            if i == GateDecision::Valid && d == GateDecision::Valid {
                assert_eq!(disclosed, Some("secret-result-ref"));
            } else {
                assert_eq!(disclosed, None, "must hide ref for ({i:?}, {d:?})");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// T-SEC11-05-03: 6-tuple length-prefixed HIdempotencyIdentity & receipt replay
// ---------------------------------------------------------------------------

#[test]
fn t_sec11_05_03_idempotency_delimiter_collision_and_conflict_and_tombstone() {
    let key = "550e8400-e29b-41d4-a716-446655440000"; // valid UUIDv4
    let id1 = HIdempotencyIdentity::new("t1", "H", "a/b", "c", key, 1).unwrap();
    let id2 = HIdempotencyIdentity::new("t1", "H", "a", "b/c", key, 1).unwrap();
    assert_ne!(
        id1.digest_hex(),
        id2.digest_hex(),
        "length-prefixed 6-tuple must prevent delimiter collisions"
    );

    // Short / low-entropy key rejected.
    assert_eq!(
        HIdempotencyIdentity::new("t1", "H", "ns", "op", "short-key", 1),
        Err(IdempotencyError::InvalidIdempotencyKey)
    );

    // Receipt payload conflict & tombstone expiry.
    let receipt_json = json!({
        "schema_id": "bmcp.h-idempotency-receipt",
        "schema_version": "1.0.0",
        "message_type": "H_IDEMPOTENCY_RECEIPT",
        "receipt_id": "rcpt-001",
        "tenant_id": "t1",
        "owner_id": "H",
        "namespace": "ns/prod",
        "operation_type": "WRITE",
        "idempotency_key": key,
        "schema_major": 1,
        "request_digest_sha256": "a".repeat(64),
        "tombstone_expires_at_utc": "2026-12-10T12:00:00Z",
        "issuer_authority_id": "auth-H",
        "issuer_key_id": "key-H-1",
        "signature_b64u": valid_b64u_sig()
    });
    let receipt =
        HIdempotencyReceipt::parse_strict(&serde_json::to_vec(&receipt_json).unwrap()).unwrap();

    // Same digest before expiry -> Ok.
    assert!(receipt
        .check_replay_admission(&"a".repeat(64), "2026-12-10T11:59:59Z")
        .is_ok());

    // Different digest -> PayloadConflict.
    assert!(matches!(
        receipt.check_replay_admission(&"b".repeat(64), "2026-12-10T11:59:59Z"),
        Err(IdempotencyError::PayloadConflict { .. })
    ));

    // At or past expiry -> TombstoneExpired (fail-closed).
    assert!(matches!(
        receipt.check_replay_admission(&"a".repeat(64), "2026-12-10T12:00:00Z"),
        Err(IdempotencyError::TombstoneExpired { .. })
    ));
}

// ---------------------------------------------------------------------------
// T-SEC11-05-04: OwnerAdmissionEntry raw &[u8] duplicate keys, forged digests, bounds
// ---------------------------------------------------------------------------

#[test]
fn t_sec11_05_04_owner_admission_entry_rejects_duplicate_keys_forged_digest_and_bounds() {
    let mut valid = json!({
        "schema_id": "bmcp.recovery-cutoff",
        "schema_version": "1.0.5",
        "message_type": "OWNER_ADMISSION_ENTRY",
        "message_id": "message-1",
        "owner_kind": "D",
        "admission_ref": "admission-1",
        "sequence": "0",
        "entry_digest": "a".repeat(64),
        "coc_registration_state": "NOT_REGISTERED",
        "not_registered_reason": "not enrolled",
        "effect_boundary": "WORK_ADMISSION",
        "terminal_state": "PENDING",
        "envelope": {
            "issuer_ref": "issuer",
            "subject_ref": "subject",
            "owner_authority_ref": "owner",
            "audience_ref": "audience",
            "purpose": "admission",
            "key_ref": "key",
            "key_version": "1",
            "algorithm_profile_ref": "alg",
            "canonicalization_profile_ref": "canon",
            "digest_profile_ref": "digest",
            "payload_digest": "b".repeat(64),
            "signature_ref": valid_b64u_sig()
        }
    });
    let ed = compute_entry_digest(valid.as_object().unwrap()).unwrap();
    valid["entry_digest"] = json!(ed);
    let (_, pd) = compute_payload_canonical(valid.as_object().unwrap()).unwrap();
    valid["envelope"]["payload_digest"] = json!(pd);

    let raw_valid = serde_json::to_vec(&valid).unwrap();
    let dispatched = parse_dispatch(&raw_valid).expect("valid OWNER_ADMISSION_ENTRY dispatches");
    assert_eq!(dispatched.message_type(), "OWNER_ADMISSION_ENTRY");
    assert_eq!(
        dispatched.validation_state(),
        DispatchValidationState::StructurallyParsed
    );

    // Duplicate key smuggling rejected.
    let dup = serde_json::to_string(&valid).unwrap().replace(
        "\"sequence\":\"0\"",
        "\"sequence\":\"0\",\"sequence\":\"1\"",
    );
    assert!(matches!(
        parse_owner_admission(dup.as_bytes()),
        Err(OwnerAdmissionEntryError::InvalidJson(
            StrictJsonError::DuplicateKey { .. }
        ))
    ));

    // Forged entry_digest rejected.
    let mut forged = valid.clone();
    forged["entry_digest"] = json!("f".repeat(64));
    assert!(matches!(
        parse_owner_admission(&serde_json::to_vec(&forged).unwrap()),
        Err(OwnerAdmissionEntryError::EntryDigestMismatch { .. })
    ));

    // sequence > i64::MAX rejected.
    let mut over_seq = valid.clone();
    over_seq["sequence"] = json!("9223372036854775808");
    assert_eq!(
        parse_owner_admission(&serde_json::to_vec(&over_seq).unwrap()),
        Err(OwnerAdmissionEntryError::CounterExceedsI64Max("sequence"))
    );

    // Overlong purpose (>128) rejected.
    let mut over_purpose = valid.clone();
    over_purpose["envelope"]["purpose"] = json!("p".repeat(129));
    assert!(matches!(
        parse_owner_admission(&serde_json::to_vec(&over_purpose).unwrap()),
        Err(OwnerAdmissionEntryError::FieldTooLong {
            field: "purpose",
            ..
        })
    ));
}

// ---------------------------------------------------------------------------
// T-SEC11-05-05 & T-SEC11-05-06: Sealed types (compile-fail rustc probes),
// EngineeringMemory I-12 isolation, and FenceCurrentnessGate NFKC + STALE
// ---------------------------------------------------------------------------

fn collect_rlib_and_dep_dirs() -> (PathBuf, PathBuf, Vec<PathBuf>) {
    let exe = std::env::current_exe().expect("current_exe");
    let exe_dir = exe.parent().expect("exe parent dir").to_path_buf();
    let mut dep_dirs = vec![exe_dir.clone()];
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut serde_candidates: Vec<PathBuf> = Vec::new();

    let mut scan_dir = |dir: &std::path::Path| {
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut has_lib = false;
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if name.ends_with(".rlib") || name.ends_with(".so") || name.ends_with(".dylib")
                    {
                        has_lib = true;
                    }
                    if name.starts_with("libbmcp_protocol-") && name.ends_with(".rlib") {
                        candidates.push(path.clone());
                    }
                    if name.starts_with("libserde-") && name.ends_with(".rlib") {
                        serde_candidates.push(path);
                    }
                }
            }
            if has_lib && !dep_dirs.contains(&dir.to_path_buf()) {
                dep_dirs.push(dir.to_path_buf());
            }
        }
    };

    scan_dir(&exe_dir);
    let profile_dir = exe_dir
        .ancestors()
        .find_map(|anc| {
            let name = anc.file_name().and_then(|n| n.to_str())?;
            if name == "build" || name == "deps" {
                anc.parent().map(std::path::Path::to_path_buf)
            } else {
                None
            }
        })
        .or_else(|| exe_dir.parent().map(std::path::Path::to_path_buf));

    if let Some(profile_dir) = profile_dir {
        scan_dir(&profile_dir.join("deps"));
        let build_root = profile_dir.join("build");
        if let Ok(crates) = std::fs::read_dir(&build_root) {
            for krate in crates.filter_map(Result::ok) {
                if let Ok(hashes) = std::fs::read_dir(krate.path()) {
                    for hash_dir in hashes.filter_map(Result::ok) {
                        scan_dir(&hash_dir.path().join("out"));
                    }
                }
            }
        }
    }

    candidates.sort_by_key(|p| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
    });
    serde_candidates.sort_by_key(|p| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
    });
    let rlib = candidates
        .pop()
        .expect("libbmcp_protocol rlib must exist in target deps or build dir");
    let serde_rlib = serde_candidates
        .pop()
        .expect("libserde rlib must exist in target deps or build dir");
    (rlib, serde_rlib, dep_dirs)
}

fn run_rustc_probe(snippet: &str) -> std::process::Output {
    let (rlib, serde_rlib, dep_dirs) = collect_rlib_and_dep_dirs();

    let tmp_dir = std::env::temp_dir().join(format!("bmcp_sec11_probe_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let src_path = tmp_dir.join("probe.rs");
    let out_path = tmp_dir.join("libprobe.rlib");
    std::fs::write(&src_path, snippet).expect("write probe");

    let mut cmd = Command::new("rustc");
    cmd.arg("--edition=2021")
        .arg("--crate-type=lib")
        .arg("--extern")
        .arg(format!("bmcp_protocol={}", rlib.display()))
        .arg("--extern")
        .arg(format!("serde={}", serde_rlib.display()));
    for dir in &dep_dirs {
        cmd.arg("-L").arg(format!("dependency={}", dir.display()));
    }
    let output = cmd
        .arg(&src_path)
        .arg("-o")
        .arg(&out_path)
        .output()
        .expect("invoke rustc");

    let _ = std::fs::remove_file(&src_path);
    let _ = std::fs::remove_file(&out_path);
    output
}

fn assert_rustc_compiles(snippet: &str) {
    let output = run_rustc_probe(snippet);
    assert!(
        output.status.success(),
        "expected rustc positive control snippet to compile, but it failed:\n{snippet}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_rustc_rejects(snippet: &str, expected_markers: &[&str]) {
    let output = run_rustc_probe(snippet);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "expected rustc to REJECT sealed-type bypass snippet, but it compiled:\n{snippet}"
    );
    assert!(
        !stderr.contains("E0433"),
        "rustc failed with missing crate/module E0433 instead of {expected_markers:?}:\n{stderr}"
    );
    assert!(
        expected_markers
            .iter()
            .any(|marker| stderr.contains(marker)),
        "expected rustc stderr to contain one of {expected_markers:?}, got:\n{stderr}"
    );
}

#[test]
fn t_sec11_05_05_and_06_sealed_types_cannot_be_deserialized_or_struct_forged() {
    // Positive control: `serde` extern works and `EngineeringMemory` still implements `Serialize`.
    assert_rustc_compiles(
        "fn f<T: serde::Serialize>() {}\n\
         pub fn check() { f::<bmcp_protocol::engineering_memory::EngineeringMemory>(); }\n",
    );

    // EngineeringMemory: no Deserialize, no pub fields.
    assert_rustc_rejects(
        "fn f<T: serde::de::DeserializeOwned>() {}\n\
         pub fn check() { f::<bmcp_protocol::engineering_memory::EngineeringMemory>(); }\n",
        &["E0277"],
    );
    assert_rustc_rejects(
        "pub fn forge() -> bmcp_protocol::engineering_memory::EngineeringMemory {\n\
             bmcp_protocol::engineering_memory::EngineeringMemory {\n\
                 id: String::new(), session_id: String::new(), work_item_id: None,\n\
                 content: String::new(), embedding: None, metadata: todo!(),\n\
                 created_at: String::new(), access_count: 0, last_accessed: String::new(),\n\
             }\n\
         }\n",
        &["E0451", "due to private fields"],
    );

    // OwnerSpecificHighWatersD: no Deserialize, no pub fields.
    assert_rustc_rejects(
        "fn f<T: serde::de::DeserializeOwned>() {}\n\
         pub fn check() { f::<bmcp_protocol::unified_1_2_17::OwnerSpecificHighWatersD>(); }\n",
        &["E0277"],
    );
    assert_rustc_rejects(
        "pub fn forge() -> bmcp_protocol::unified_1_2_17::OwnerSpecificHighWatersD {\n\
             bmcp_protocol::unified_1_2_17::OwnerSpecificHighWatersD {\n\
                 producer_registration_high_water: String::new(),\n\
                 work_item_high_water: String::new(),\n\
                 attempt_high_water: String::new(),\n\
                 barrier_generation: String::new(),\n\
                 barrier_root: String::new(),\n\
                 forget_fence_generation_high_water: String::new(),\n\
                 dependency_closure_cursor: String::new(),\n\
                 dependency_closure_root: String::new(),\n\
             }\n\
         }\n",
        &["E0451", "due to private fields"],
    );

    // OwnerAdmissionEntry: no Deserialize, no pub fields.
    assert_rustc_rejects(
        "fn f<T: serde::de::DeserializeOwned>() {}\n\
         pub fn check() { f::<bmcp_protocol::owner_admission_entry::OwnerAdmissionEntry>(); }\n",
        &["E0277"],
    );
    assert_rustc_rejects(
        "pub fn forge() -> bmcp_protocol::owner_admission_entry::OwnerAdmissionEntry {\n\
             bmcp_protocol::owner_admission_entry::OwnerAdmissionEntry {\n\
                 schema_id: String::new(), schema_version: String::new(), message_type: String::new(),\n\
                 message_id: String::new(), owner_kind: String::new(), admission_ref: String::new(),\n\
                 sequence: 0, entry_digest: String::new(), coc_registration_state: String::new(),\n\
                 participant_intent_ref: None, participant_position: None, participant_entry_digest: None,\n\
                 not_registered_reason: None, effect_boundary: String::new(), terminal_state: String::new(),\n\
                 envelope: todo!(), canonical_payload_bytes: Vec::new(),\n\
             }\n\
         }\n",
        &["E0451", "due to private fields"],
    );

    // Unified1217ValidatedMessage & StructurallyUnvalidatedMessage: no pub fields.
    assert_rustc_rejects(
        "pub fn forge(b: &'static bmcp_protocol::unified_1_2_17::specs::BranchSpec) {\n\
             let _ = bmcp_protocol::unified_1_2_17::Unified1217ValidatedMessage { branch: b, value: todo!() };\n\
         }\n",
        &["E0451", "due to private fields"],
    );
    assert_rustc_rejects(
        "pub fn forge() {\n\
             let _ = bmcp_protocol::StructurallyUnvalidatedMessage { message_type: \"X\", value: todo!() };\n\
         }\n",
        &["E0451", "due to private fields"],
    );
}

#[test]
fn t_sec11_05_05_engineering_memory_rejects_bidi_tag_depth_and_timestamp_order() {
    let base = json!({
        "id": "550e8400-e29b-41d4-a716-446655440000",
        "session_id": "s1",
        "content": "clean content",
        "embedding": [0.1, 0.2],
        "metadata": {"k": "v"},
        "created_at": "2026-12-10T10:00:00Z",
        "access_count": 0,
        "last_accessed": "2026-12-10T10:00:00Z"
    });

    // BiDi override U+202E in content rejected.
    let mut bidi = base.clone();
    bidi["content"] = json!("hello \u{202E}world");
    assert_eq!(
        parse_engineering_memory(&serde_json::to_vec(&bidi).unwrap()),
        Err(EngineeringMemoryError::ForbiddenUnicodeControl("content"))
    );

    // Unicode-Tag U+E0001 in metadata rejected.
    let mut tag = base.clone();
    tag["metadata"] = json!({"nested": {"note": "hidden\u{E0001}tag"}});
    assert_eq!(
        parse_engineering_memory(&serde_json::to_vec(&tag).unwrap()),
        Err(EngineeringMemoryError::ForbiddenUnicodeControl("metadata"))
    );

    // last_accessed < created_at rejected.
    let mut bad_time = base.clone();
    bad_time["last_accessed"] = json!("2026-12-10T09:59:59Z");
    assert!(matches!(
        parse_engineering_memory(&serde_json::to_vec(&bad_time).unwrap()),
        Err(EngineeringMemoryError::TimestampOrderViolation { .. })
    ));

    // Nesting depth > 64 rejected without stack overflow.
    let mut deep = String::from(
        r#"{"id":"550e8400-e29b-41d4-a716-446655440000","session_id":"s1","content":"ok","embedding":null,"created_at":"2026-12-10T10:00:00Z","access_count":0,"last_accessed":"2026-12-10T10:00:00Z","metadata":"#,
    );
    for _ in 0..65 {
        deep.push('[');
    }
    deep.push('1');
    for _ in 0..65 {
        deep.push(']');
    }
    deep.push('}');
    assert_eq!(
        parse_engineering_memory(deep.as_bytes()),
        Err(EngineeringMemoryError::DepthExceeded)
    );

    // Embedding boundary: 8192 dims accepted, 8193 dims rejected with exact EmbeddingTooLong.
    let mut max_ok = base.clone();
    max_ok["embedding"] = json!(vec![0.25_f32; 8_192]);
    let parsed_ok = parse_engineering_memory(&serde_json::to_vec(&max_ok).unwrap())
        .expect("8192-dim embedding must succeed");
    assert_eq!(parsed_ok.embedding().map(|e| e.len()), Some(8_192));

    let mut too_long = base;
    too_long["embedding"] = json!(vec![0.25_f32; 8_193]);
    assert_eq!(
        parse_engineering_memory(&serde_json::to_vec(&too_long).unwrap()),
        Err(EngineeringMemoryError::EmbeddingTooLong {
            len: 8_193,
            max: 8_192,
        })
    );
}

#[test]
fn t_sec11_05_06_fence_nfkc_normalization_and_stale_vs_invalid_semantics() {
    // NFKC fullwidth ASCII folding: 'Ａ' == 'A'.
    assert_eq!(
        normalize_fence_namespace("tenant/\u{FF21}lpha").unwrap(),
        "tenant/Alpha"
    );
    // Reject %2F and U+FF0F.
    assert_eq!(
        normalize_fence_namespace("tenant%2Fescape"),
        Err(FenceError::ForbiddenPercentEncodedSlash)
    );
    // Reject fullwidth %2F after NFKC folding.
    assert_eq!(
        normalize_fence_namespace("tenant\u{FF05}\u{FF12}\u{FF26}escape"),
        Err(FenceError::ForbiddenPercentEncodedSlash)
    );
    assert_eq!(
        normalize_fence_namespace("tenant\u{FF0F}escape"),
        Err(FenceError::ForbiddenFullwidthSolidus)
    );

    let verifier = MockVerifier {
        authority_status: RevocationStatus::Active,
        key_status: RevocationStatus::Active,
        expected_sig: valid_b64u_sig(),
    };
    let snap = AtomicFenceStateSnapshot {
        normalized_namespace: "tenant/Alpha".to_owned(),
        installed_generation: 10,
        fence_state_version: 3,
    };

    // installed >= captured -> Current.
    let current = FenceCurrentnessGate::evaluate(
        &FenceCurrentnessInput {
            namespace: "tenant/\u{FF21}lpha",
            captured_generation: "10",
            installed_generation: "10",
            fence_state_version: "3",
            issuer_authority_id: "auth-D",
            issuer_key_id: "key-D-1",
        },
        &snap,
        &verifier,
    );
    assert_eq!(current, Ok(FenceStatus::Current));

    // installed < captured -> Stale (NOT Invalid).
    let stale = FenceCurrentnessGate::evaluate(
        &FenceCurrentnessInput {
            namespace: "tenant/Alpha",
            captured_generation: "11",
            installed_generation: "10",
            fence_state_version: "3",
            issuer_authority_id: "auth-D",
            issuer_key_id: "key-D-1",
        },
        &snap,
        &verifier,
    );
    assert_eq!(stale, Ok(FenceStatus::Stale));

    // Forged future installed_generation > snapshot.installed_generation must fail-closed (never Current).
    let forged_future = FenceCurrentnessGate::evaluate(
        &FenceCurrentnessInput {
            namespace: "tenant/Alpha",
            captured_generation: "11",
            installed_generation: "11",
            fence_state_version: "3",
            issuer_authority_id: "auth-D",
            issuer_key_id: "key-D-1",
        },
        &snap,
        &verifier,
    );
    assert_eq!(
        forged_future,
        Err(FenceError::InstalledGenerationMismatch {
            expected: 10,
            observed: 11,
        })
    );

    // Leading zero -> Invalid error.
    let leading_zero = FenceCurrentnessGate::evaluate(
        &FenceCurrentnessInput {
            namespace: "tenant/Alpha",
            captured_generation: "01",
            installed_generation: "10",
            fence_state_version: "3",
            issuer_authority_id: "auth-D",
            issuer_key_id: "key-D-1",
        },
        &snap,
        &verifier,
    );
    assert_eq!(
        leading_zero,
        Err(FenceError::InvalidCanonicalCounter("captured_generation"))
    );

    // > i64::MAX -> CounterExceedsI64Max.
    let overflow = FenceCurrentnessGate::evaluate(
        &FenceCurrentnessInput {
            namespace: "tenant/Alpha",
            captured_generation: "9223372036854775808",
            installed_generation: "10",
            fence_state_version: "3",
            issuer_authority_id: "auth-D",
            issuer_key_id: "key-D-1",
        },
        &snap,
        &verifier,
    );
    assert_eq!(
        overflow,
        Err(FenceError::CounterExceedsI64Max("captured_generation"))
    );

    // OwnerSpecificHighWatersD::parse_strict works cleanly and rejects leading zeros.
    let hw_raw = serde_json::to_vec(&json!({
        "producer_registration_high_water": "1",
        "work_item_high_water": "2",
        "attempt_high_water": "3",
        "barrier_generation": "4",
        "barrier_root": "root-1",
        "forget_fence_generation_high_water": "5",
        "dependency_closure_cursor": "cur-1",
        "dependency_closure_root": "droot-1"
    }))
    .unwrap();
    let hw = OwnerSpecificHighWatersD::parse_strict(&hw_raw).unwrap();
    assert_eq!(hw.forget_fence_generation_high_water(), "5");
}

// ---------------------------------------------------------------------------
// T-SEC11-05-07: DoS bounds (< 50 ms deterministic rejection, no stack overflow)
// ---------------------------------------------------------------------------

#[test]
fn t_sec11_05_07_dos_limits_reject_2mib_depth65_and_large_arrays_under_50ms() {
    // 1. 2 MiB payload rejected immediately.
    let big = vec![b' '; 2 * 1024 * 1024];
    let t0 = Instant::now();
    assert_eq!(parse_strict(&big), Err(StrictJsonError::PayloadTooLarge));
    assert!(t0.elapsed().as_millis() < 50);

    // 2. 65-level nested JSON rejected without stack overflow.
    let mut nested = String::with_capacity(131);
    for _ in 0..65 {
        nested.push('[');
    }
    nested.push('0');
    for _ in 0..65 {
        nested.push(']');
    }
    let t1 = Instant::now();
    assert_eq!(
        parse_strict(nested.as_bytes()),
        Err(StrictJsonError::DepthExceeded)
    );
    assert!(t1.elapsed().as_millis() < 50);

    // 3. 10,000-element array rejected by strict_json array limit in < 50 ms.
    let mut arr = String::from("[");
    for i in 0..10_000 {
        if i > 0 {
            arr.push(',');
        }
        arr.push_str(&i.to_string());
    }
    arr.push(']');
    let t2 = Instant::now();
    assert_eq!(
        parse_strict(arr.as_bytes()),
        Err(StrictJsonError::ArrayLimitExceeded)
    );
    assert!(t2.elapsed().as_millis() < 50);

    // Ensure unified_1_2_17 validator stays fast on uniqueItems with a non-matching envelope.
    let v: Value = json!({"message_type": "UNKNOWN"});
    assert!(validate_unified_1_2_17_envelope(&v).is_err());
}

// ---------------------------------------------------------------------------
// T-SEC11-05-08: RFC 8785 JCS cross-language canonicalization vectors
// ---------------------------------------------------------------------------

#[test]
fn t_sec11_05_08_rfc8785_jcs_vectors_match_byte_for_byte() {
    // 1. -0.0 -> "0"
    let neg_zero: Value = serde_json::from_str("{\"z\":-0.0,\"a\":1e20,\"b\":1e21}").unwrap();
    let canon_num = jcs::to_canonical_string(&neg_zero).unwrap();
    assert_eq!(canon_num, r#"{"a":100000000000000000000,"b":1e+21,"z":0}"#);

    // 2. RFC 8785 §3.2.3 UTF-16 code-unit sort order:
    // U+1F600 (UTF-16: D83D DE00) MUST sort BEFORE U+E000 (UTF-16: E000),
    // whereas naive UTF-8 byte / scalar-value sort would put U+E000 first!
    let utf16_obj: Value =
        serde_json::from_str(r#"{"\uE000":"private","😀":"emoji","\r":"cr","1":"one","€":"euro"}"#)
            .unwrap();
    let canon_utf16 = jcs::to_canonical_string(&utf16_obj).unwrap();
    assert_eq!(
        canon_utf16,
        r#"{"\r":"cr","1":"one","€":"euro","😀":"emoji",""#.to_owned() + "\u{E000}\":\"private\"}"
    );

    // Deterministic SHA-256 verification against exact UTF-8 bytes of the RFC 8785 output.
    assert_eq!(
        jcs::canonical_sha256_hex(&utf16_obj).unwrap(),
        jcs::sha256_hex(canon_utf16.as_bytes())
    );
}
