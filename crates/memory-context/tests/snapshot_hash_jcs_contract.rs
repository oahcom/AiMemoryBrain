use memory_context::canonical_hash::canonicalize_json_value;
use memory_context::{
    change_set_payload_hash_v1, commit_change_set, content_hash_for, eval_snapshot_hash_jcs_v1,
    snapshot_hash, snapshot_hash_v1, to_jcs_bytes, ChangeSetId, ChangeSetStatus, CommitOutcome,
    ContextBudgetSummary, ContextChangeSet, ContextEntryVersion, ContextError, ContextHead,
    ContextOperation, ContextTier, ContextVersionId, EntryState, IdempotencyLog, VersionMetadata,
};
use memory_domain::{ActorRef, OpaqueId};
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;

fn sample_entry(id: &str, content: &str) -> ContextEntryVersion {
    ContextEntryVersion {
        entry_id: OpaqueId::new(id).unwrap(),
        memory_id: OpaqueId::new(format!("mem-{id}")).unwrap(),
        memory_version_id: OpaqueId::new(format!("ver-{id}")).unwrap(),
        revision: 1,
        state: EntryState::Active,
        tier: ContextTier::P1,
        priority: 10,
        activation_reason: "jcs-contract-test".into(),
        rendered_content: content.into(),
        source_refs: vec![OpaqueId::new("src-1").unwrap()],
        evidence_refs: vec![],
        epistemic_qualifiers: vec![],
        content_hash: content_hash_for(content),
        rendered_bytes: content.len(),
        valid_time: None,
        temporal_ref: None,
    }
}

#[test]
fn jcs_sorts_object_keys_by_utf16_code_units_per_rfc_8785() {
    // RFC 8785 §3.2.3 sorting test vector:
    // U+1F600 (surrogate pair D83D DE00) MUST sort BEFORE U+E000 (BMP E000)
    // and U+FB33 (BMP FB33), even though in UTF-8 U+1F600 (F0 9F 98 80) > U+E000 (EE 80 80).
    let value = json!({
        "\u{20ac}": "Euro Sign",
        "\r": "Carriage Return",
        "1": "One",
        "\u{0080}": "Control",
        "\u{f6}": "Latin Small Letter O With Diaeresis",
        "\u{1f600}": "Emoji: Grinning Face",
        "\u{e000}": "Private Use",
        "\n": "Newline",
        "a": "Lowercase a",
    });

    let canonical = String::from_utf8(canonicalize_json_value(&value).unwrap()).unwrap();
    let expected = concat!(
        r#"{"\n":"Newline","\r":"Carriage Return","1":"One","a":"Lowercase a","#,
        "\"\u{0080}\":\"Control\",\"\u{00f6}\":\"Latin Small Letter O With Diaeresis\",",
        "\"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Emoji: Grinning Face\",",
        "\"\u{e000}\":\"Private Use\"}"
    );
    assert_eq!(canonical, expected);
}

#[test]
fn jcs_formats_numbers_per_rfc_8785_appendix_b() {
    let value = json!({
        "neg_zero": -0.0,
        "int": 42,
        "large_fixed": 1e20_f64,
        "large_exp": 1e21_f64,
        "small_fixed": 1e-6_f64,
        "small_exp": 1e-7_f64,
        "tiny": 1e-27_f64,
        "frac": 4.50_f64,
        "neg": -2e-3_f64,
    });
    let canonical = String::from_utf8(canonicalize_json_value(&value).unwrap()).unwrap();
    assert_eq!(
        canonical,
        r#"{"frac":4.5,"int":42,"large_exp":1e+21,"large_fixed":100000000000000000000,"neg":-0.002,"neg_zero":0,"small_exp":1e-7,"small_fixed":0.000001,"tiny":1e-27}"#
    );
}

#[test]
fn jcs_escapes_control_chars_and_preserves_unicode_and_slash() {
    let value = json!({
        "slash": "a/b",
        "ctrl": "\u{0000}\u{0008}\u{000c}\n\r\t\u{001f}",
        "cjk": "中文记忆",
    });
    let canonical = String::from_utf8(canonicalize_json_value(&value).unwrap()).unwrap();
    assert_eq!(
        canonical,
        r#"{"cjk":"中文记忆","ctrl":"\u0000\b\f\n\r\t\u001f","slash":"a/b"}"#
    );
}

#[test]
fn snapshot_hash_uses_sha256_jcs_with_zero_legacy_fallback() {
    let entries = vec![
        sample_entry("entry-b", "second"),
        sample_entry("entry-a", "first"),
    ];
    let reversed = vec![entries[1].clone(), entries[0].clone()];

    let digest_a = snapshot_hash(&entries).unwrap();
    let digest_b = snapshot_hash(&reversed).unwrap();

    assert_eq!(digest_a, digest_b);
    assert_eq!(digest_a, snapshot_hash_v1(&entries).unwrap());
    assert!(digest_a.starts_with("sha256:"));
    assert_eq!(digest_a.len(), 71);
    assert!(digest_a[7..]
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
}

#[test]
fn dual_domain_hashes_are_strictly_separated_for_identical_payloads() {
    let entries = vec![sample_entry("entry-1", "grounded memory fact")];
    let mut sorted = entries.clone();
    sorted.sort_by(|l, r| l.entry_id.cmp(&r.entry_id));

    let v1_snapshot = snapshot_hash_v1(&entries).unwrap();
    let v1_changeset = change_set_payload_hash_v1(&sorted).unwrap();
    let eval_jcs = eval_snapshot_hash_jcs_v1(&sorted).unwrap();

    for digest in [&v1_snapshot, &v1_changeset, &eval_jcs] {
        assert!(digest.starts_with("sha256:"));
        assert_eq!(digest.len(), 71);
        assert!(digest[7..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }
    assert_ne!(v1_snapshot, v1_changeset);
    assert_ne!(v1_snapshot, eval_jcs);
    assert_ne!(v1_changeset, eval_jcs);

    // JCS bytes themselves are deterministic across repeated calls.
    assert_eq!(
        to_jcs_bytes(&sorted).unwrap(),
        to_jcs_bytes(&sorted).unwrap()
    );
}

#[test]
fn commit_idempotent_replay_succeeds_after_head_advances() {
    let initial_head = ContextHead {
        context_id: OpaqueId::new("ctx-cas-idem").unwrap(),
        version: Some(ContextVersionId::new("v1").unwrap()),
        sequence: 1,
    };
    let added = sample_entry("entry-1", "fact-one");
    let mut change_set = ContextChangeSet {
        change_set_id: ChangeSetId::new("cs-1").unwrap(),
        context_id: initial_head.context_id.clone(),
        base_version: initial_head.version.clone(),
        target_version: None,
        operations: vec![ContextOperation::AddEntry {
            operation_id: "op-1".into(),
            entry: added.clone(),
        }],
        reason: "initial add".into(),
        actor_ref: ActorRef {
            actor_id: OpaqueId::new("actor-1").unwrap(),
        },
        created_at: "2026-12-10T00:00:00Z".into(),
        idempotency_key: "idem-key-1".into(),
        payload_hash: String::new(),
        policy_epoch: 1,
        status: ChangeSetStatus::Prepared,
        correlation_id: None,
        causation_id: None,
        result_ref: None,
    };
    change_set.payload_hash = change_set.compute_payload_hash().unwrap();
    assert!(change_set.payload_hash.starts_with("sha256:"));
    assert_eq!(change_set.payload_hash.len(), 71);

    let metadata = VersionMetadata {
        context_version_id: ContextVersionId::new("v2").unwrap(),
        schema_version: "1".into(),
        scope_fingerprint: "scope-fp".into(),
        canonical_watermarks: vec![],
        policy_epoch: 1,
        snapshot_ref: "snapshot://v2".into(),
        snapshot_hash: snapshot_hash(std::slice::from_ref(&added)).unwrap(),
        budget_summary: ContextBudgetSummary {
            entry_count: 1,
            rendered_bytes: added.rendered_bytes,
        },
        committed_at: "2026-12-10T00:00:01Z".into(),
        actor_ref: ActorRef {
            actor_id: OpaqueId::new("actor-1").unwrap(),
        },
        reason: "initial add".into(),
    };

    let mut idempotency = IdempotencyLog::default();
    let first = commit_change_set(
        &initial_head,
        change_set.clone(),
        &[],
        &mut idempotency,
        1,
        metadata.clone(),
    )
    .expect("first commit must succeed");
    let committed_version = match first {
        CommitOutcome::Committed { version, .. } => version,
        other => panic!("expected Committed, got {other:?}"),
    };

    // Advance head to v2 (simulating a client retry after network timeout).
    let advanced_head = ContextHead {
        context_id: initial_head.context_id.clone(),
        version: Some(committed_version.context_version_id.clone()),
        sequence: committed_version.sequence,
    };

    let replay = commit_change_set(
        &advanced_head,
        change_set.clone(),
        std::slice::from_ref(&added),
        &mut idempotency,
        1,
        metadata.clone(),
    )
    .expect("idempotent retry after head advance must replay instead of BaseVersionMismatch");
    assert!(matches!(
        replay,
        CommitOutcome::Replayed { ref version, .. } if version.context_version_id == committed_version.context_version_id
    ));

    // Reusing the same idempotency key with a different payload must still fail with IdempotencyConflict.
    let mut conflicting = change_set;
    conflicting.operations = vec![ContextOperation::AddEntry {
        operation_id: "op-2".into(),
        entry: sample_entry("entry-2", "different"),
    }];
    conflicting.payload_hash = conflicting.compute_payload_hash().unwrap();
    let conflict = commit_change_set(
        &advanced_head,
        conflicting,
        std::slice::from_ref(&added),
        &mut idempotency,
        1,
        metadata,
    );
    assert_eq!(conflict, Err(ContextError::IdempotencyConflict));
}

#[derive(Serialize)]
struct NestedFloatPayload {
    label: String,
    score_f64: f64,
    score_f32: f32,
    series: Vec<f64>,
    metrics: BTreeMap<String, f64>,
}

#[test]
fn jcs_rejects_non_finite_floats_fail_closed_across_scalars_structs_arrays_and_maps() {
    // Scalar f64 / f32 non-finite values must fail closed instead of coercing to JSON null.
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(matches!(
            to_jcs_bytes(&bad),
            Err(ContextError::Serialization(_))
        ));
        assert!(matches!(
            eval_snapshot_hash_jcs_v1(&bad),
            Err(ContextError::Serialization(_))
        ));
    }
    for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        assert!(matches!(
            to_jcs_bytes(&bad),
            Err(ContextError::Serialization(_))
        ));
    }

    // Nested struct f64 field: NaN, +Inf, -Inf.
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let payload = NestedFloatPayload {
            label: "struct-f64".into(),
            score_f64: bad,
            score_f32: 1.0,
            series: vec![1.0, 2.0],
            metrics: BTreeMap::from([("ok".into(), 0.5)]),
        };
        assert!(matches!(
            to_jcs_bytes(&payload),
            Err(ContextError::Serialization(_))
        ));
    }

    // Nested struct f32 field: NaN.
    let bad_f32_struct = NestedFloatPayload {
        label: "struct-f32".into(),
        score_f64: 1.0,
        score_f32: f32::NAN,
        series: vec![1.0],
        metrics: BTreeMap::new(),
    };
    assert!(matches!(
        to_jcs_bytes(&bad_f32_struct),
        Err(ContextError::Serialization(_))
    ));

    // Nested array element: +Infinity.
    let bad_array = NestedFloatPayload {
        label: "array-inf".into(),
        score_f64: 1.0,
        score_f32: 1.0,
        series: vec![0.25, f64::INFINITY],
        metrics: BTreeMap::new(),
    };
    assert!(matches!(
        to_jcs_bytes(&bad_array),
        Err(ContextError::Serialization(_))
    ));

    // Nested map value: -Infinity.
    let bad_map = NestedFloatPayload {
        label: "map-neg-inf".into(),
        score_f64: 1.0,
        score_f32: 1.0,
        series: vec![0.25],
        metrics: BTreeMap::from([("neg_inf".into(), f64::NEG_INFINITY)]),
    };
    assert!(matches!(
        to_jcs_bytes(&bad_map),
        Err(ContextError::Serialization(_))
    ));
}
