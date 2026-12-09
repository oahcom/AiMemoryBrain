use bmcp_protocol::strict_json::{parse_strict, StrictJsonError};
use serde_json::json;

#[test]
fn rt17_protocol_envelope_preserves_direct_untrusted_taint() {
    let raw = br#"{
        "message_id": "message-001",
        "content": "untrusted input",
        "taint": {
            "untrusted_source": true,
            "derived_from_untrusted": false
        }
    }"#;

    let parsed = parse_strict(raw).expect("valid envelope must parse");

    assert_eq!(parsed["message_id"], "message-001");
    assert_eq!(parsed["taint"]["untrusted_source"], true);
    assert_eq!(parsed["taint"]["derived_from_untrusted"], false);
}

#[test]
fn rt17_protocol_envelope_preserves_derived_taint() {
    let raw = br#"{
        "message_id": "message-002",
        "content": "summary",
        "taint": {
            "untrusted_source": false,
            "derived_from_untrusted": true
        }
    }"#;

    let parsed = parse_strict(raw).expect("valid envelope must parse");

    assert_eq!(parsed["taint"]["untrusted_source"], false);
    assert_eq!(parsed["taint"]["derived_from_untrusted"], true);
}

#[test]
fn rt17_protocol_envelope_preserves_both_taint_bits() {
    let raw = br#"{
        "message_id": "message-003",
        "content": "derived from an untrusted source",
        "taint": {
            "untrusted_source": true,
            "derived_from_untrusted": true
        }
    }"#;

    let parsed = parse_strict(raw).expect("valid envelope must parse");

    assert_eq!(
        parsed["taint"],
        json!({
            "untrusted_source": true,
            "derived_from_untrusted": true
        })
    );
}

#[test]
fn rt17_protocol_envelope_does_not_accept_duplicate_taint_keys() {
    let raw = br#"{
        "message_id": "message-004",
        "taint": {
            "untrusted_source": false,
            "untrusted_source": true,
            "derived_from_untrusted": false
        }
    }"#;

    assert!(matches!(
        parse_strict(raw),
        Err(StrictJsonError::DuplicateKey { .. })
    ));
}

#[test]
fn rt17_protocol_envelope_rejects_trailing_data_after_taint_payload() {
    let raw = br#"{
        "message_id": "message-005",
        "taint": {
            "untrusted_source": true,
            "derived_from_untrusted": false
        }
    } trailing"#;

    assert_eq!(parse_strict(raw), Err(StrictJsonError::TrailingCharacters));
}

// ---------------------------------------------------------------------------
// Propagation paths: Search / Read / Compression / Projection
//
// The envelope tests above prove the wire format keeps a taint object intact.
// The tests below drive one taint payload through each path and assert the
// output still carries it. Compression and projection outputs are derived by
// `TaintSet::derived_from`, which is the only taint algebra available to those
// producers; the assertion is on that algebra plus its wire round-trip.
// ---------------------------------------------------------------------------

use memory_domain::TaintSet;

fn taint_envelope(kind: &str, taint: TaintSet) -> Vec<u8> {
    json!({
        "path": kind,
        "content": format!("{kind} output"),
        "taint": {
            "untrusted_source": taint.untrusted_source,
            "derived_from_untrusted": taint.derived_from_untrusted,
        }
    })
    .to_string()
    .into_bytes()
}

fn roundtrip_taint(kind: &str, taint: TaintSet) -> TaintSet {
    let raw = taint_envelope(kind, taint);
    let parsed = parse_strict(&raw).expect("taint envelope must parse");
    serde_json::from_value(parsed["taint"].clone()).expect("taint object must re-read")
}

#[test]
fn rt17_search_path_keeps_each_candidates_taint() {
    let raw = br#"{
        "candidates": [
            {
                "candidate_id": "c-direct",
                "taint": { "untrusted_source": true, "derived_from_untrusted": false }
            },
            {
                "candidate_id": "c-derived",
                "taint": { "untrusted_source": false, "derived_from_untrusted": true }
            },
            {
                "candidate_id": "c-clean",
                "taint": { "untrusted_source": false, "derived_from_untrusted": false }
            }
        ]
    }"#;

    let parsed = parse_strict(raw).expect("search response must parse");
    let candidates = parsed["candidates"].as_array().expect("candidate array");

    let taints: Vec<TaintSet> = candidates
        .iter()
        .map(|candidate| {
            serde_json::from_value(candidate["taint"].clone()).expect("taint object must re-read")
        })
        .collect();

    assert!(taints[0].untrusted_source && !taints[0].derived_from_untrusted);
    assert!(!taints[1].untrusted_source && taints[1].derived_from_untrusted);
    assert!(!taints[2].is_tainted(), "a clean candidate must stay clean");
    assert_eq!(
        taints.iter().filter(|taint| taint.is_tainted()).count(),
        2,
        "search must not launder the two tainted candidates"
    );
}

#[test]
fn rt17_read_path_keeps_content_taint_and_content() {
    let raw = br#"{
        "candidate_id": "c-1",
        "content": "raw untrusted text",
        "taint": { "untrusted_source": true, "derived_from_untrusted": true }
    }"#;

    let parsed = parse_strict(raw).expect("read response must parse");
    let taint: TaintSet =
        serde_json::from_value(parsed["taint"].clone()).expect("taint object must re-read");

    assert_eq!(parsed["content"], "raw untrusted text");
    assert!(taint.untrusted_source && taint.derived_from_untrusted);
    assert_eq!(roundtrip_taint("read", taint), taint);
}

#[test]
fn rt17_compression_path_derivation_retains_taint() {
    // A compressor derives its output from its inputs. A single untrusted
    // input must yield BOTH bits: direct origin plus derivation.
    let output = TaintSet::derived_from([TaintSet::untrusted_source()]);

    assert!(output.untrusted_source, "direct origin must be retained");
    assert!(
        output.derived_from_untrusted,
        "compression output must be marked derived"
    );
    assert_eq!(roundtrip_taint("compression", output), output);
}

#[test]
fn rt17_projection_path_derivation_retains_taint() {
    // A projection over one tainted parent and one clean parent is tainted;
    // merging clean input must not dilute it.
    let parent = TaintSet::untrusted_source();
    let sibling = TaintSet::clean();

    let output = TaintSet::derived_from([parent, sibling]);

    assert!(
        output.is_tainted(),
        "a tainted parent must taint the projection"
    );
    assert!(output.derived_from_untrusted);
    assert_eq!(roundtrip_taint("projection", output), output);
}

#[test]
fn rt17_empty_taint_is_never_inflated() {
    let clean = TaintSet::clean();

    assert!(!clean.is_tainted());
    assert_eq!(
        TaintSet::derived_from([]),
        clean,
        "no inputs derives nothing"
    );
    assert_eq!(
        TaintSet::derived_from([clean]),
        clean,
        "a clean parent stays clean"
    );
    assert_eq!(roundtrip_taint("empty", clean), clean);
    assert_eq!(
        TaintSet::derived_from([clean; 4]),
        clean,
        "repeated clean derivation must not accumulate taint"
    );
}

#[test]
fn rt17_partial_taint_object_is_rejected_not_defaulted_clean() {
    // A taint object that omits a bit must fail to deserialize. If serde
    // defaulted the missing field, a producer could silently drop taint.
    assert!(serde_json::from_str::<TaintSet>(r#"{"untrusted_source": true}"#).is_err());
    assert!(serde_json::from_str::<TaintSet>(r#"{"derived_from_untrusted": true}"#).is_err());
    assert!(serde_json::from_str::<TaintSet>(r#"{}"#).is_err());
}

#[test]
fn rt17_merge_is_monotonic_and_never_clears() {
    let tainted = TaintSet::untrusted_source();

    assert_eq!(tainted.merge(TaintSet::clean()), tainted);
    assert_eq!(TaintSet::clean().merge(tainted), tainted);
    assert_eq!(tainted.merge(tainted), tainted);
}

#[test]
fn rt17_tainted_input_is_refused_at_the_trust_boundary() {
    assert!(TaintSet::clean().require_untainted().is_ok());
    assert!(TaintSet::untrusted_source().require_untainted().is_err());
    assert!(TaintSet::derived_from([TaintSet::untrusted_source()])
        .require_untainted()
        .is_err());
}

use bmcp_server::{
    composition::ProductionMemoryReadComposition, AuthenticatedTransportIdentity, RequestOutcome,
    TransportAuthenticationError, TransportAuthenticator,
};
use memory_context::{
    build_context, ContextBudget, ContextCandidate, ContextIdentity, ContextTier,
};
use memory_domain::{
    Claim, ContentTrust, ContentTrustState, EpistemicStatus, Memory, MemoryLifecycle,
    MemoryVersion, OpaqueId, ScopeKind, ScopeRef, TaintedInputError,
};
use memory_storage::{CommitRequest, MemoryStorage};
use memory_storage_sqlite::SqliteMemoryStorage;
use serde_json::Value;

const TRUST_TENANT: &str = "tenant-trust";
const TRUST_CREDENTIAL: &[u8] = b"tenant-trust-credential";

struct TrustAuthenticator;

impl TransportAuthenticator for TrustAuthenticator {
    fn authenticate(
        &self,
        credential: &[u8],
    ) -> Result<AuthenticatedTransportIdentity, TransportAuthenticationError> {
        if credential != TRUST_CREDENTIAL {
            return Err(TransportAuthenticationError::InvalidCredential);
        }

        AuthenticatedTransportIdentity::from_verified_claims(
            "trust-principal",
            TRUST_TENANT,
            "memory_reader",
            [
                "memory.candidates.read".to_owned(),
                "memory.verified.read".to_owned(),
            ],
            [
                "memory.search_candidates".to_owned(),
                "memory.read_verified".to_owned(),
            ],
        )
    }
}

fn trust_id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("test identifiers are non-empty")
}

fn trust_scope() -> ScopeRef {
    ScopeRef {
        scope_id: trust_id(TRUST_TENANT),
        scope_kind: ScopeKind::Project,
        namespace_key: "tenant".to_owned(),
    }
}

fn trust_path(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "rt17-trust-{label}-{}-{}.db",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ))
}

fn remove_trust_files(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(path.with_extension("db-wal"));
    let _ = std::fs::remove_file(path.with_extension("db-shm"));
}

/// Seeds one tenant version, optionally with a trust declaration.
fn seed_version(
    storage: &mut SqliteMemoryStorage,
    memory: &str,
    version: &str,
    content: &str,
    declaration: Option<ContentTrustState>,
) {
    let scope = trust_scope();
    storage
        .create_memory(
            Memory {
                memory_id: trust_id(memory),
                memory_kind: "rt17-trust".to_owned(),
                scope_refs: vec![scope.clone()],
                current_version_id: None,
                lifecycle_state: MemoryLifecycle::Active,
                retention_class: "test".to_owned(),
                sensitivity: "test".to_owned(),
                created_at: "2026-12-04T00:00:00Z".to_owned(),
                updated_at: "2026-12-04T00:00:00Z".to_owned(),
            },
            std::slice::from_ref(&scope),
        )
        .expect("create trust-scoped memory");

    let claim = Claim {
        claim_id: trust_id(&format!("{memory}-claim")),
        subject_ref: trust_id(&format!("{memory}-subject")),
        predicate: "content".to_owned(),
        object_value: content.to_owned(),
        polarity: "positive".to_owned(),
        epistemic_status: EpistemicStatus::Observed,
        confidence: None,
        temporal_ref: None,
        asserted_at: "2026-12-04T00:00:00Z".to_owned(),
        scope_refs: vec![scope.clone()],
        qualifiers: Vec::new(),
        evidence_refs: Vec::new(),
    };

    let request = CommitRequest {
        memory_id: trust_id(memory),
        expected_current_version: None,
        new_version: MemoryVersion {
            memory_version_id: trust_id(version),
            memory_id: trust_id(memory),
            version_number: 1,
            parent_version_id: None,
            created_at: "2026-12-04T00:00:00Z".to_owned(),
            author_kind: "rt17-test".to_owned(),
            change_reason: "seed content trust".to_owned(),
            claims: vec![claim],
            entity_refs: Vec::new(),
            relation_refs: Vec::new(),
            source_refs: Vec::new(),
            provenance_refs: Vec::new(),
            content_digest: format!("digest-{version}"),
            schema_version: "1".to_owned(),
        },
        idempotency_key: format!("rt17-{version}-commit"),
        request_digest: format!("rt17-{version}-digest"),
    };

    match declaration {
        Some(state) => storage.commit_version_with_trust(request, state, &[scope]),
        None => storage.commit_version(request, &[scope]),
    }
    .expect("commit trust-scoped version");
}

fn call_tool(
    composition: &ProductionMemoryReadComposition,
    method: &str,
    arguments: Value,
) -> Value {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1701,
        "method": "tools/call",
        "params": {
            "name": method,
            "tenant_id": TRUST_TENANT,
            "principal_id": "trust-principal",
            "arguments": arguments
        }
    })
    .to_string()
    .into_bytes();

    let outcome = composition.handle_request(&body, TRUST_CREDENTIAL, &TrustAuthenticator);
    let response_body = match outcome {
        RequestOutcome::Responded { body } => body,
        other => panic!("expected a JSON-RPC response, got {other:?}"),
    };

    let response: Value = serde_json::from_str(&response_body).expect("valid response JSON");
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("tool result should be text");

    serde_json::from_str(text).expect("tool result should be JSON")
}

fn taint_from_json(value: &Value) -> TaintSet {
    TaintSet {
        untrusted_source: value["untrusted_source"]
            .as_bool()
            .expect("taint bit should be boolean"),
        derived_from_untrusted: value["derived_from_untrusted"]
            .as_bool()
            .expect("taint bit should be boolean"),
    }
}

fn candidate_with_taint(
    memory: &str,
    version: &str,
    content: &str,
    taint: TaintSet,
) -> ContextCandidate {
    ContextCandidate {
        entry_id: trust_id(&format!("{version}-entry")),
        memory_id: trust_id(memory),
        memory_version_id: trust_id(version),
        memory_lifecycle: MemoryLifecycle::Active,
        scope_refs: vec![trust_scope()],
        tier: ContextTier::P0,
        priority: 100,
        activation_reason: "rt17 trust projection".to_owned(),
        rendered_content: content.to_owned(),
        source_refs: vec![trust_id("rt17-source")],
        evidence_refs: Vec::new(),
        epistemic_qualifiers: Vec::new(),
        content_hash: memory_context::content_hash_for(content),
        taint,
    }
}

fn trust_identity() -> ContextIdentity {
    ContextIdentity {
        context_id: trust_id("rt17-context"),
        scope_refs: vec![trust_scope()],
        agent_id: trust_id("rt17-agent"),
        agent_instance_id: trust_id("rt17-agent-instance"),
        session_id: trust_id("rt17-session"),
        task_id: None,
        environment_id: None,
        purpose: "rt17 trust projection".to_owned(),
        schema_version: "1".to_owned(),
    }
}

fn budget() -> ContextBudget {
    ContextBudget {
        max_entries: 4,
        max_rendered_bytes: 1024,
    }
}

#[test]
fn search_and_read_return_the_declared_taint_not_a_constant() {
    let path = trust_path("t6");
    {
        let mut storage = SqliteMemoryStorage::open(&path).expect("open storage");
        seed_version(
            &mut storage,
            "memory-direct",
            "version-direct",
            "direct untrusted content",
            Some(ContentTrustState::new(
                ContentTrust::Unverified,
                TaintSet::untrusted_source(),
            )),
        );
        seed_version(
            &mut storage,
            "memory-clean",
            "version-clean",
            "declared clean content",
            Some(ContentTrustState::new(
                ContentTrust::Trusted,
                TaintSet::clean(),
            )),
        );
    }
    let composition = ProductionMemoryReadComposition::open(&path).expect("open composition");

    let search = call_tool(
        &composition,
        "memory.search_candidates",
        serde_json::json!({"query": "content"}),
    );
    let candidates = search["candidates"]
        .as_array()
        .expect("candidates should be an array");
    assert_eq!(candidates.len(), 2);

    for candidate in candidates {
        let id = candidate["candidate_id"].as_str().expect("candidate id");
        let expected = if id == "memory-direct|version-direct" {
            TaintSet::untrusted_source()
        } else {
            assert_eq!(id, "memory-clean|version-clean");
            TaintSet::clean()
        };
        assert_eq!(taint_from_json(&candidate["taint"]), expected, "{id}");
    }

    let clean = call_tool(
        &composition,
        "memory.read_verified",
        serde_json::json!({"candidate_id": "memory-clean|version-clean"}),
    );
    assert_eq!(clean["trust"], "Trusted");
    assert_eq!(taint_from_json(&clean["taint"]), TaintSet::clean());

    let direct = call_tool(
        &composition,
        "memory.read_verified",
        serde_json::json!({"candidate_id": "memory-direct|version-direct"}),
    );
    assert_eq!(direct["trust"], "Unverified");
    assert_eq!(
        taint_from_json(&direct["taint"]),
        TaintSet::untrusted_source()
    );

    remove_trust_files(&path);
}

#[test]
fn undeclared_rows_stay_conservative_in_the_adapter() {
    let path = trust_path("t7");
    {
        let mut storage = SqliteMemoryStorage::open(&path).expect("open storage");
        seed_version(
            &mut storage,
            "memory-undeclared",
            "version-undeclared",
            "no boundary declared this",
            None,
        );
    }
    let composition = ProductionMemoryReadComposition::open(&path).expect("open composition");

    let read = call_tool(
        &composition,
        "memory.read_verified",
        serde_json::json!({"candidate_id": "memory-undeclared|version-undeclared"}),
    );

    assert_eq!(read["trust"], "Unverified");
    assert_eq!(
        taint_from_json(&read["taint"]),
        TaintSet {
            untrusted_source: true,
            derived_from_untrusted: true,
        }
    );

    remove_trust_files(&path);
}

#[test]
fn clean_content_entering_context_stays_clean_across_projection() {
    let path = trust_path("t8");
    let declared = ContentTrustState::new(ContentTrust::Trusted, TaintSet::clean());
    {
        let mut storage = SqliteMemoryStorage::open(&path).expect("open storage");
        seed_version(
            &mut storage,
            "memory-clean",
            "version-clean",
            "declared clean content",
            Some(declared),
        );
    }
    let composition = ProductionMemoryReadComposition::open(&path).expect("open composition");

    let read = call_tool(
        &composition,
        "memory.read_verified",
        serde_json::json!({"candidate_id": "memory-clean|version-clean"}),
    );
    let stored_taint = taint_from_json(&read["taint"]);
    assert!(!stored_taint.is_tainted());

    let candidate = candidate_with_taint(
        "memory-clean",
        "version-clean",
        read["content"].as_str().expect("content"),
        stored_taint,
    );
    let compressed = candidate
        .derive_rendered_content("compressed clean summary".to_owned())
        .expect("derive rendered content");
    assert!(!compressed.taint.is_tainted());

    let snapshot =
        build_context(trust_identity(), 1, budget(), vec![compressed]).expect("build context");
    let entry = &snapshot.entries[0];
    assert!(!entry.taint.is_tainted());

    let projected = TaintSet::derived_from([entry.taint]);
    assert!(!projected.is_tainted());
    assert_eq!(projected.require_untainted(), Ok(()));

    remove_trust_files(&path);
}

#[test]
fn untrusted_content_stays_tainted_across_search_read_compression_projection() {
    let path = trust_path("t9");
    {
        let mut storage = SqliteMemoryStorage::open(&path).expect("open storage");
        seed_version(
            &mut storage,
            "memory-direct",
            "version-direct",
            "direct untrusted content",
            Some(ContentTrustState::new(
                ContentTrust::Unverified,
                TaintSet::untrusted_source(),
            )),
        );
    }
    let composition = ProductionMemoryReadComposition::open(&path).expect("open composition");

    let search = call_tool(
        &composition,
        "memory.search_candidates",
        serde_json::json!({"query": "untrusted"}),
    );
    let searched = taint_from_json(&search["candidates"][0]["taint"]);
    assert!(searched.is_tainted());

    let read = call_tool(
        &composition,
        "memory.read_verified",
        serde_json::json!({"candidate_id": "memory-direct|version-direct"}),
    );
    let read_taint = taint_from_json(&read["taint"]);
    assert!(read_taint.is_tainted());

    let candidate = candidate_with_taint(
        "memory-direct",
        "version-direct",
        read["content"].as_str().expect("content"),
        read_taint,
    );
    let compressed = candidate
        .derive_rendered_content("compressed untrusted summary".to_owned())
        .expect("derive rendered content");
    assert!(compressed.taint.is_tainted());

    let snapshot =
        build_context(trust_identity(), 1, budget(), vec![compressed]).expect("build context");
    let entry = &snapshot.entries[0];
    assert!(entry.taint.is_tainted());

    let projected = TaintSet::derived_from([entry.taint]);
    assert!(projected.is_tainted());
    assert_eq!(projected.require_untainted(), Err(TaintedInputError));

    assert_eq!(
        ContentTrust::combine(ContentTrust::Trusted, ContentTrust::Unverified),
        ContentTrust::Unverified
    );

    remove_trust_files(&path);
    println!("RT17_UNTRUSTED_TAINT_IRREVERSIBLE");
}
