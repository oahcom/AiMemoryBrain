use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bmcp_server::composition::ProductionMemoryReadComposition;
use bmcp_server::{
    handle_request_body, handle_request_body_with_admission,
    handle_request_body_with_production_policy, AdmissionConfig, AuthenticatedTransportIdentity,
    ReplayGuard, RequestOutcome, RunningServer, RuntimeAdmissionController, ServerConfig,
    StartError, TransportAuthPolicy, TransportAuthenticationError, TransportAuthenticator,
};
use memory_domain::{
    Claim, ContentTrust, ContentTrustState, EpistemicStatus, Memory, MemoryLifecycle,
    MemoryVersion, OpaqueId, ScopeKind, ScopeRef, TaintSet,
};
use memory_storage::{CommitRequest, MemoryStorage};
use memory_storage_sqlite::SqliteMemoryStorage;
use serde_json::Value;

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "bmcp-issue31-{label}-{}-{nanos}-{seq}.sqlite",
            std::process::id()
        ));
        Self { path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(self.path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(self.path.with_extension("sqlite-shm"));
    }
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value.to_owned()).expect("valid opaque id")
}

fn tenant_scope(tenant: &str) -> ScopeRef {
    ScopeRef {
        scope_id: id(tenant),
        scope_kind: ScopeKind::Project,
        namespace_key: "tenant".to_owned(),
    }
}

fn seed_memory(
    storage: &mut SqliteMemoryStorage,
    tenant: &str,
    memory_id: &str,
    version_id: &str,
    text: &str,
    provenance_ref: Option<&str>,
    trust: Option<ContentTrustState>,
) {
    let scope = tenant_scope(tenant);
    let memory = Memory {
        memory_id: id(memory_id),
        memory_kind: "note".to_owned(),
        scope_refs: vec![scope.clone()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Active,
        retention_class: "test".to_owned(),
        sensitivity: "test".to_owned(),
        created_at: "2026-12-10T00:00:00Z".to_owned(),
        updated_at: "2026-12-10T00:00:00Z".to_owned(),
    };
    storage
        .create_memory(memory, std::slice::from_ref(&scope))
        .expect("create memory");

    let claim = Claim {
        claim_id: id(&format!("claim-{version_id}")),
        subject_ref: id(&format!("subject-{version_id}")),
        predicate: "says".to_owned(),
        object_value: text.to_owned(),
        polarity: "positive".to_owned(),
        epistemic_status: EpistemicStatus::Observed,
        confidence: Some("0.9".to_owned()),
        temporal_ref: None,
        asserted_at: "2026-12-10T00:00:00Z".to_owned(),
        scope_refs: vec![scope.clone()],
        qualifiers: Vec::new(),
        evidence_refs: vec![id("ev-1")],
    };

    let version = MemoryVersion {
        memory_version_id: id(version_id),
        memory_id: id(memory_id),
        version_number: 1,
        parent_version_id: None,
        created_at: "2026-12-10T00:00:00Z".to_owned(),
        author_kind: "system".to_owned(),
        change_reason: "seed".to_owned(),
        claims: vec![claim],
        entity_refs: Vec::new(),
        relation_refs: Vec::new(),
        source_refs: vec![id("src-default")],
        provenance_refs: provenance_ref.into_iter().map(id).collect(),
        content_digest: format!("sha256:digest-{version_id}"),
        schema_version: "1".to_owned(),
    };

    let request = CommitRequest {
        memory_id: id(memory_id),
        expected_current_version: None,
        new_version: version,
        idempotency_key: format!("idem-{version_id}"),
        request_digest: format!("req-{version_id}"),
    };

    match trust {
        Some(state) => storage.commit_version_with_trust(request, state, &[scope]),
        None => storage.commit_version(request, &[scope]),
    }
    .expect("commit revision");
}

struct MultiTenantAuth {
    now_ms: u64,
}

impl TransportAuthenticator for MultiTenantAuth {
    fn authenticate(
        &self,
        credential: &[u8],
    ) -> Result<AuthenticatedTransportIdentity, TransportAuthenticationError> {
        let token = std::str::from_utf8(credential)
            .map_err(|_| TransportAuthenticationError::InvalidCredential)?;
        match token {
            "tok-tenant-a" => AuthenticatedTransportIdentity::from_verified_claims_with_context(
                "principal-a",
                "tenant-a",
                "memory_reader",
                [
                    "memory.candidates.read".to_owned(),
                    "memory.verified.read".to_owned(),
                ],
                [
                    "memory.search_candidates".to_owned(),
                    "memory.read_verified".to_owned(),
                ],
                Some("issuer-prod".to_owned()),
                Some("bmcp-server".to_owned()),
                Some(10),
                Some(self.now_ms + 60_000),
                Some(format!("nonce-a-{}", self.now_ms)),
                BTreeMap::new(),
            ),
            "tok-tenant-b" => AuthenticatedTransportIdentity::from_verified_claims_with_context(
                "principal-b",
                "tenant-b",
                "memory_reader",
                [
                    "memory.candidates.read".to_owned(),
                    "memory.verified.read".to_owned(),
                ],
                [
                    "memory.search_candidates".to_owned(),
                    "memory.read_verified".to_owned(),
                ],
                Some("issuer-prod".to_owned()),
                Some("bmcp-server".to_owned()),
                Some(10),
                Some(self.now_ms + 60_000),
                Some(format!("nonce-b-{}", self.now_ms)),
                BTreeMap::new(),
            ),
            "tok-expired" => AuthenticatedTransportIdentity::from_verified_claims_with_context(
                "principal-a",
                "tenant-a",
                "memory_reader",
                ["memory.verified.read".to_owned()],
                ["memory.read_verified".to_owned()],
                Some("issuer-prod".to_owned()),
                Some("bmcp-server".to_owned()),
                Some(10),
                Some(1),
                Some("nonce-expired".to_owned()),
                BTreeMap::new(),
            ),
            "tok-wrong-aud" => AuthenticatedTransportIdentity::from_verified_claims_with_context(
                "principal-a",
                "tenant-a",
                "memory_reader",
                ["memory.verified.read".to_owned()],
                ["memory.read_verified".to_owned()],
                Some("issuer-prod".to_owned()),
                Some("wrong-aud".to_owned()),
                Some(10),
                Some(self.now_ms + 60_000),
                Some("nonce-aud".to_owned()),
                BTreeMap::new(),
            ),
            "tok-stale-epoch" => AuthenticatedTransportIdentity::from_verified_claims_with_context(
                "principal-a",
                "tenant-a",
                "memory_reader",
                ["memory.verified.read".to_owned()],
                ["memory.read_verified".to_owned()],
                Some("issuer-prod".to_owned()),
                Some("bmcp-server".to_owned()),
                Some(2),
                Some(self.now_ms + 60_000),
                Some("nonce-epoch".to_owned()),
                BTreeMap::new(),
            ),
            "tok-replay" => AuthenticatedTransportIdentity::from_verified_claims_with_context(
                "principal-a",
                "tenant-a",
                "memory_reader",
                ["memory.verified.read".to_owned()],
                ["memory.read_verified".to_owned()],
                Some("issuer-prod".to_owned()),
                Some("bmcp-server".to_owned()),
                Some(10),
                Some(self.now_ms + 60_000),
                Some("fixed-replay-nonce".to_owned()),
                BTreeMap::new(),
            ),
            _ => Err(TransportAuthenticationError::InvalidCredential),
        }
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn response_json(outcome: RequestOutcome) -> Value {
    match outcome {
        RequestOutcome::Responded { body } => serde_json::from_str(&body).expect("valid JSON"),
        other => panic!("expected Responded, got {other:?}"),
    }
}

#[test]
fn non_loopback_bind_fails_closed_without_opt_in_and_authenticator() {
    let err = RunningServer::start(ServerConfig::new("0.0.0.0:0"))
        .err()
        .expect("0.0.0.0 bind must fail closed by default");
    assert!(matches!(err, StartError::InsecureConfiguration { .. }));

    let err_no_auth =
        RunningServer::start(ServerConfig::new("0.0.0.0:0").with_allow_non_loopback_bind(true))
            .err()
            .expect("0.0.0.0 bind without TransportAuthenticator must fail closed");
    assert!(matches!(
        err_no_auth,
        StartError::InsecureConfiguration { .. }
    ));
}

#[test]
fn anti_enumeration_catalog_and_zero_trust_auth_policy() {
    let auth = MultiTenantAuth {
        now_ms: now_epoch_ms(),
    };
    let policy = TransportAuthPolicy {
        expected_audience: Some("bmcp-server".to_owned()),
        min_permission_epoch: Some(5),
        require_expiry: true,
        require_nonce: true,
        replay_guard: Some(ReplayGuard::new(64)),
    };

    // Anonymous tools/list must not expose identity-gated memory tools.
    let list_req = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let anon_list = response_json(handle_request_body_with_production_policy(
        list_req, 5_000, b"", &auth, &policy, None,
    ));
    let anon_names: Vec<&str> = anon_list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(!anon_names.contains(&"memory.search_candidates"));
    assert!(!anon_names.contains(&"memory.read_verified"));

    // Authenticated tools/list exposes authorized tools.
    let auth_list = response_json(handle_request_body_with_production_policy(
        list_req,
        5_000,
        b"tok-tenant-a",
        &auth,
        &policy,
        None,
    ));
    let auth_names: Vec<&str> = auth_list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(auth_names.contains(&"memory.search_candidates"));
    assert!(auth_names.contains(&"memory.read_verified"));

    // Unknown, Phase-2, and unauthenticated protected tools all return -32602 "unknown tool".
    for tool_name in [
        "nonexistent.tool",
        "validate_applied_delivery_evidence",
        "memory.read_verified",
    ] {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"{tool_name}","arguments":{{}}}}}}"#
        );
        let resp = response_json(handle_request_body_with_production_policy(
            req.as_bytes(),
            5_000,
            b"",
            &auth,
            &policy,
            None,
        ));
        assert_eq!(resp["error"]["code"], -32602);
        assert!(resp["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("unknown tool:"));
    }

    // Expired, wrong-audience, and stale-epoch credentials all fail closed.
    let call_req = br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memory.read_verified","arguments":{"candidate_id":"m|v"}}}"#;
    for bad_token in [
        b"tok-expired".as_slice(),
        b"tok-wrong-aud",
        b"tok-stale-epoch",
    ] {
        let resp = response_json(handle_request_body_with_production_policy(
            call_req, 5_000, bad_token, &auth, &policy, None,
        ));
        assert_eq!(resp["error"]["code"], -32602);
    }

    // Single-use nonce replay fails closed on the second use.
    let first = response_json(handle_request_body_with_production_policy(
        call_req,
        5_000,
        b"tok-replay",
        &auth,
        &policy,
        None,
    ));
    // First call passes auth and hits NotWired (since memory_port is None).
    assert_eq!(first["result"]["isError"], true);
    assert!(first["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("NotWired"));

    let replay = response_json(handle_request_body_with_production_policy(
        call_req,
        5_000,
        b"tok-replay",
        &auth,
        &policy,
        None,
    ));
    assert_eq!(replay["error"]["code"], -32602);
}

#[test]
fn json_depth_limit_duplicate_keys_and_cancelled_notification() {
    // Nesting depth > 128 must be rejected cleanly without stack overflow.
    let mut deep = String::from(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":"#);
    for _ in 0..135 {
        deep.push('[');
    }
    for _ in 0..135 {
        deep.push(']');
    }
    deep.push('}');
    assert!(matches!(
        handle_request_body(deep.as_bytes()),
        RequestOutcome::Rejected { .. }
    ));

    // Duplicate keys in top-level request must be rejected.
    let dup = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","method":"tools/list"}"#;
    assert!(matches!(
        handle_request_body(dup),
        RequestOutcome::Rejected { .. }
    ));

    // `notifications/cancelled` with no `id` produces no response.
    let cancel =
        br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#;
    assert!(matches!(
        handle_request_body(cancel),
        RequestOutcome::Unknown { .. }
    ));
}

#[test]
fn tenant_isolation_forget_fence_rejected_trust_and_provenance() {
    let db = TempDb::new("tenant-isolation");
    {
        let mut store = SqliteMemoryStorage::open(&db.path).unwrap();
        seed_memory(
            &mut store,
            "tenant-a",
            "mem-a-ok",
            "ver-a-ok",
            "alpha secret payload",
            Some("prov-origin-a"),
            Some(ContentTrustState::new(
                ContentTrust::Trusted,
                TaintSet::clean(),
            )),
        );
        seed_memory(
            &mut store,
            "tenant-a",
            "mem-a-rejected",
            "ver-a-rejected",
            "alpha rejected payload",
            Some("prov-rejected"),
            Some(ContentTrustState::new(
                ContentTrust::Rejected,
                TaintSet::untrusted_source(),
            )),
        );
        seed_memory(
            &mut store,
            "tenant-a",
            "mem-a-fenced",
            "ver-a-fenced",
            "alpha fenced payload",
            Some("prov-fenced"),
            Some(ContentTrustState::new(
                ContentTrust::Trusted,
                TaintSet::clean(),
            )),
        );
        seed_memory(
            &mut store,
            "tenant-b",
            "mem-b-ok",
            "ver-b-ok",
            "alpha tenant-b payload",
            Some("prov-origin-b"),
            Some(ContentTrustState::new(
                ContentTrust::Trusted,
                TaintSet::clean(),
            )),
        );

        drop(store);
        let conn = rusqlite::Connection::open(&db.path).expect("open sqlite for fence");
        conn.execute(
            "INSERT INTO authoritative_canonical_fences
             (target_kind, target_id, d_fence_generation, d_commit_cursor, i_permission_epoch, reason_digest, recorded_at)
             VALUES ('Memory', 'mem-a-fenced', 1, 10, 1, 'sha256:forget-test', '2026-12-10T00:01:00Z')",
            [],
        )
        .expect("insert canonical fence");
    }

    let composition = ProductionMemoryReadComposition::open_with_pool_size(&db.path, 4).unwrap();
    assert_eq!(composition.pool_size(), 4);

    let auth = MultiTenantAuth {
        now_ms: now_epoch_ms(),
    };
    let policy = TransportAuthPolicy {
        expected_audience: Some("bmcp-server".to_owned()),
        min_permission_epoch: Some(5),
        require_expiry: true,
        require_nonce: false,
        replay_guard: None,
    };

    // Tenant A search returns ONLY mem-a-ok (not rejected, not fenced, not tenant-b).
    let search_req = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory.search_candidates","arguments":{"query":"alpha","limit":10}}}"#;
    let search_resp = response_json(composition.handle_request_zero_trust(
        search_req,
        b"tok-tenant-a",
        &auth,
        &policy,
    ));
    let payload: Value = serde_json::from_str(
        search_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let candidates = payload["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0]["candidate_id"], "mem-a-ok|ver-a-ok");
    assert_eq!(
        candidates[0]["provenance"]["source_subject"],
        "prov-origin-a"
    );

    // Cross-tenant, fenced, and rejected reads all return opaque NotFound.
    for blocked_id in [
        "mem-b-ok|ver-b-ok",
        "mem-a-fenced|ver-a-fenced",
        "mem-a-rejected|ver-a-rejected",
    ] {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"memory.read_verified","arguments":{{"candidate_id":"{blocked_id}"}}}}}}"#
        );
        let resp = response_json(composition.handle_request_zero_trust(
            req.as_bytes(),
            b"tok-tenant-a",
            &auth,
            &policy,
        ));
        assert_eq!(resp["result"]["isError"], true);
        assert_eq!(
            resp["result"]["content"][0]["text"].as_str().unwrap(),
            r#"{"error":"NotFound"}"#
        );
    }
}

#[test]
fn concurrent_read_only_pool_serves_parallel_readers_without_hol_blocking() {
    let db = TempDb::new("concurrent-pool");
    {
        let mut store = SqliteMemoryStorage::open(&db.path).unwrap();
        for i in 0..20 {
            seed_memory(
                &mut store,
                "tenant-a",
                &format!("mem-pool-{i}"),
                &format!("ver-pool-{i}"),
                &format!("concurrent pool record {i}"),
                Some("prov-pool"),
                Some(ContentTrustState::new(
                    ContentTrust::Trusted,
                    TaintSet::clean(),
                )),
            );
        }
    }

    let composition = Arc::new(
        ProductionMemoryReadComposition::open_with_pool_and_admission(
            &db.path,
            4,
            AdmissionConfig {
                max_concurrency: 16,
                max_per_principal: 8,
                ..AdmissionConfig::default()
            },
        )
        .unwrap(),
    );
    let auth = Arc::new(MultiTenantAuth {
        now_ms: now_epoch_ms(),
    });
    let policy = Arc::new(TransportAuthPolicy {
        expected_audience: Some("bmcp-server".to_owned()),
        min_permission_epoch: Some(5),
        require_expiry: true,
        require_nonce: false,
        replay_guard: None,
    });

    let mut handles = Vec::new();
    for worker in 0..8 {
        let comp = Arc::clone(&composition);
        let auth = Arc::clone(&auth);
        let policy = Arc::clone(&policy);
        handles.push(std::thread::spawn(move || {
            for iter in 0..10 {
                let target = (worker + iter) % 20;
                let req = format!(
                    r#"{{"jsonrpc":"2.0","id":{iter},"method":"tools/call","params":{{"name":"memory.read_verified","arguments":{{"candidate_id":"mem-pool-{target}|ver-pool-{target}"}}}}}}"#
                );
                let resp = response_json(comp.handle_request_zero_trust(
                    req.as_bytes(),
                    b"tok-tenant-a",
                    auth.as_ref(),
                    policy.as_ref(),
                ));
                assert_eq!(resp["result"]["isError"], false);
                let inner: Value = serde_json::from_str(
                    resp["result"]["content"][0]["text"].as_str().unwrap(),
                )
                .unwrap();
                assert_eq!(
                    inner["content"],
                    format!("concurrent pool record {target}")
                );
            }
        }));
    }

    for handle in handles {
        handle.join().expect("reader thread should succeed");
    }
}

#[test]
fn codel_and_p0_admission_sheds_non_p0_while_preserving_p0_read_verified() {
    let db = TempDb::new("codel");
    {
        let mut store = SqliteMemoryStorage::open(&db.path).unwrap();
        seed_memory(
            &mut store,
            "tenant-a",
            "mem-p0",
            "ver-p0",
            "critical p0 memory",
            Some("prov-p0"),
            Some(ContentTrustState::new(
                ContentTrust::Trusted,
                TaintSet::clean(),
            )),
        );
    }

    let composition = ProductionMemoryReadComposition::open(&db.path).unwrap();
    let auth = MultiTenantAuth {
        now_ms: now_epoch_ms(),
    };
    let policy = TransportAuthPolicy::default();
    let admission = RuntimeAdmissionController::new(AdmissionConfig {
        max_concurrency: 4,
        max_per_principal: 2,
        codel_target_sojourn_ms: 20,
        codel_interval_ms: 100,
        overload_retry_after_ms: 75,
    });

    // Trigger CoDel dropping state (sojourn > 20ms for >= 100ms).
    let t0 = Instant::now();
    admission.record_sojourn(Duration::from_millis(30), t0);
    assert!(!admission.is_codel_dropping());
    admission.record_sojourn(Duration::from_millis(30), t0 + Duration::from_millis(120));
    assert!(admission.is_codel_dropping());

    // P1 search_candidates is shed with Overloaded + retry_after_ms.
    let search_req = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory.search_candidates","arguments":{"query":"critical","limit":5}}}"#;
    let shed = response_json(handle_request_body_with_admission(
        search_req,
        5_000,
        b"tok-tenant-a",
        &auth,
        &policy,
        Some(composition.read_port()),
        &admission,
    ));
    assert_eq!(shed["result"]["isError"], true);
    let shed_payload: Value =
        serde_json::from_str(shed["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(shed_payload["error"], "Overloaded");
    assert_eq!(shed_payload["retry_after_ms"], 75);

    // P0 read_verified is STILL admitted during CoDel drop!
    let p0_req = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memory.read_verified","arguments":{"candidate_id":"mem-p0|ver-p0"}}}"#;
    let p0_resp = response_json(handle_request_body_with_admission(
        p0_req,
        5_000,
        b"tok-tenant-a",
        &auth,
        &policy,
        Some(composition.read_port()),
        &admission,
    ));
    assert_eq!(p0_resp["result"]["isError"], false);
}

#[test]
fn tcp_production_composition_wires_auth_and_verified_read() {
    let db = TempDb::new("tcp-prod");
    {
        let mut store = SqliteMemoryStorage::open(&db.path).unwrap();
        seed_memory(
            &mut store,
            "tenant-a",
            "mem-tcp",
            "ver-tcp",
            "tcp verified content",
            Some("prov-tcp"),
            Some(ContentTrustState::new(
                ContentTrust::Trusted,
                TaintSet::clean(),
            )),
        );
    }

    let composition = Arc::new(ProductionMemoryReadComposition::open(&db.path).unwrap());
    let auth = Arc::new(MultiTenantAuth {
        now_ms: now_epoch_ms(),
    });
    let policy = Arc::new(TransportAuthPolicy {
        expected_audience: Some("bmcp-server".to_owned()),
        min_permission_epoch: Some(5),
        require_expiry: true,
        require_nonce: false,
        replay_guard: None,
    });
    let admission = Arc::new(RuntimeAdmissionController::new(AdmissionConfig::default()));

    struct CompositionPortAdapter(Arc<ProductionMemoryReadComposition>);
    impl bmcp_server::MemoryReadPort for CompositionPortAdapter {
        fn search_candidates(
            &self,
            request: bmcp_server::SearchCandidatesRequest,
        ) -> Result<bmcp_server::SearchCandidatesResponse, bmcp_server::MemoryReadPortError>
        {
            self.0.read_port().search_candidates(request)
        }
        fn read_verified(
            &self,
            request: bmcp_server::ReadVerifiedRequest,
        ) -> Result<bmcp_server::ReadVerifiedResponse, bmcp_server::MemoryReadPortError> {
            self.0.read_port().read_verified(request)
        }
    }

    let server = RunningServer::start_with_production_composition(
        ServerConfig::new("127.0.0.1:0"),
        auth,
        Arc::new(CompositionPortAdapter(composition)),
        policy,
        admission,
    )
    .expect("start production TCP server");

    let addr = server.local_addr();

    // Unauthenticated TCP call fails closed.
    {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .write_all(
                br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory.read_verified","arguments":{"candidate_id":"mem-tcp|ver-tcp"}}}"#,
            )
            .unwrap();
        stream.write_all(b"\n").unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["error"]["code"], -32602);
    }

    // Authenticated TCP call succeeds.
    {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .write_all(
                b"AUTH tok-tenant-a\t{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"memory.read_verified\",\"arguments\":{\"candidate_id\":\"mem-tcp|ver-tcp\"}}}\n",
            )
            .unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let inner: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(inner["content"], "tcp verified content");
        assert_eq!(inner["provenance"]["source_subject"], "prov-tcp");
    }

    server.shutdown().expect("shutdown server");
}

#[test]
fn protocol_diagnostics_hides_protected_tools_under_anti_enumeration() {
    let auth = MultiTenantAuth {
        now_ms: now_epoch_ms(),
    };
    let policy = TransportAuthPolicy::default();
    let diag_req = br#"{"jsonrpc":"2.0","id":91,"method":"tools/call","params":{"name":"protocol.diagnostics","arguments":{}}}"#;

    // Zero-trust anonymous caller: protected memory tools must NOT be disclosed.
    let anon_resp = response_json(handle_request_body_with_production_policy(
        diag_req, 5_000, b"", &auth, &policy, None,
    ));
    assert_eq!(anon_resp["result"]["isError"], false);
    let anon_payload: Value =
        serde_json::from_str(anon_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let anon_tools: Vec<&str> = anon_payload["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        anon_tools,
        vec!["protocol.diagnostics", "validate_bmcp_message"]
    );

    // Zero-trust authenticated memory reader: sees all 4 Phase 1 tools.
    let auth_resp = response_json(handle_request_body_with_production_policy(
        diag_req,
        5_000,
        b"tok-tenant-a",
        &auth,
        &policy,
        None,
    ));
    assert_eq!(auth_resp["result"]["isError"], false);
    let auth_payload: Value =
        serde_json::from_str(auth_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let auth_tools: Vec<&str> = auth_payload["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        auth_tools,
        vec![
            "protocol.diagnostics",
            "memory.search_candidates",
            "memory.read_verified",
            "validate_bmcp_message",
        ]
    );

    // Legacy non-anti-enumeration path preserves all 4 tools even anonymously.
    let legacy_resp = response_json(handle_request_body(diag_req));
    assert_eq!(legacy_resp["result"]["isError"], false);
    let legacy_payload: Value = serde_json::from_str(
        legacy_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(legacy_payload["tools"].as_array().unwrap().len(), 4);
}

#[test]
fn production_composition_enforces_admission_p0_reserve_quota_and_codel_recovery() {
    // Overflow-safe admission controller construction for extreme max_concurrency.
    let _huge = RuntimeAdmissionController::new(AdmissionConfig {
        max_concurrency: usize::MAX,
        ..AdmissionConfig::default()
    });

    let db = TempDb::new("composition-admission");
    {
        let mut store = SqliteMemoryStorage::open(&db.path).unwrap();
        seed_memory(
            &mut store,
            "tenant-a",
            "mem-adm",
            "ver-adm",
            "admission protected content",
            Some("prov-adm"),
            Some(ContentTrustState::new(
                ContentTrust::Trusted,
                TaintSet::clean(),
            )),
        );
    }

    let composition = ProductionMemoryReadComposition::open_with_pool_and_admission(
        &db.path,
        4,
        AdmissionConfig {
            max_concurrency: 4,
            max_per_principal: 1,
            codel_target_sojourn_ms: 500,
            codel_interval_ms: 40,
            overload_retry_after_ms: 60,
        },
    )
    .unwrap();
    let auth = MultiTenantAuth {
        now_ms: now_epoch_ms(),
    };
    let policy = TransportAuthPolicy::default();

    // 1. Trigger CoDel dropping on the composition's built-in admission controller,
    // verify handle_request_zero_trust sheds P1 search_candidates, admits P0
    // read_verified, and automatically recovers CoDel on the fast P0 sojourn.
    let t0 = Instant::now();
    composition
        .admission()
        .record_sojourn(Duration::from_millis(600), t0);
    composition
        .admission()
        .record_sojourn(Duration::from_millis(600), t0 + Duration::from_millis(50));
    assert!(composition.admission().is_codel_dropping());

    let search_req = br#"{"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"memory.search_candidates","arguments":{"query":"admission","limit":5}}}"#;
    let shed_resp = response_json(composition.handle_request_zero_trust(
        search_req,
        b"tok-tenant-a",
        &auth,
        &policy,
    ));
    assert_eq!(shed_resp["result"]["isError"], true);
    let shed_payload: Value =
        serde_json::from_str(shed_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(shed_payload["error"], "Overloaded");
    assert_eq!(shed_payload["retry_after_ms"], 60);

    let p0_req = br#"{"jsonrpc":"2.0","id":102,"method":"tools/call","params":{"name":"memory.read_verified","arguments":{"candidate_id":"mem-adm|ver-adm"}}}"#;
    let p0_resp = response_json(composition.handle_request_zero_trust(
        p0_req,
        b"tok-tenant-a",
        &auth,
        &policy,
    ));
    assert_eq!(p0_resp["result"]["isError"], false);
    // Fast P0 execution (< 15ms target) automatically clears CoDel drop state.
    assert!(!composition.admission().is_codel_dropping());

    // Subsequent P1 search succeeds after automatic CoDel recovery.
    let recovered_resp = response_json(composition.handle_request_zero_trust(
        search_req,
        b"tok-tenant-a",
        &auth,
        &policy,
    ));
    assert_eq!(recovered_resp["result"]["isError"], false);

    // 2. Real slow dispatch triggers CoDel automatically, enforces per-principal
    // QuotaExceeded, and preserves P0 reserved slots while non-P0 is saturated.
    use std::sync::{Barrier, Condvar, Mutex};

    struct SlowBlockingPort {
        inner: Arc<ProductionMemoryReadComposition>,
        gate: Arc<(Mutex<bool>, Condvar)>,
        entered: Arc<Barrier>,
    }

    impl bmcp_server::MemoryReadPort for SlowBlockingPort {
        fn search_candidates(
            &self,
            request: bmcp_server::SearchCandidatesRequest,
        ) -> Result<bmcp_server::SearchCandidatesResponse, bmcp_server::MemoryReadPortError>
        {
            self.entered.wait();
            let (lock, cvar) = &*self.gate;
            let mut release = lock.lock().unwrap();
            while !*release {
                release = cvar.wait(release).unwrap();
            }
            self.inner.read_port().search_candidates(request)
        }

        fn read_verified(
            &self,
            request: bmcp_server::ReadVerifiedRequest,
        ) -> Result<bmcp_server::ReadVerifiedResponse, bmcp_server::MemoryReadPortError> {
            self.inner.read_port().read_verified(request)
        }
    }

    let comp_arc = Arc::new(composition);
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let entered = Arc::new(Barrier::new(2));
    let slow_port = Arc::new(SlowBlockingPort {
        inner: Arc::clone(&comp_arc),
        gate: Arc::clone(&gate),
        entered: Arc::clone(&entered),
    });
    // max_concurrency = 2 -> p0_reserved_slots = 1, non_p0_cap = 1, max_per_principal = 1.
    let live_admission = Arc::new(RuntimeAdmissionController::new(AdmissionConfig {
        max_concurrency: 2,
        max_per_principal: 1,
        codel_target_sojourn_ms: 15,
        codel_interval_ms: 35,
        overload_retry_after_ms: 40,
    }));

    let worker_port = Arc::clone(&slow_port);
    let worker_adm = Arc::clone(&live_admission);
    let worker = std::thread::spawn(move || {
        let auth = MultiTenantAuth {
            now_ms: now_epoch_ms(),
        };
        let policy = TransportAuthPolicy::default();
        response_json(handle_request_body_with_admission(
            search_req,
            5_000,
            b"tok-tenant-a",
            &auth,
            &policy,
            Some(worker_port.as_ref()),
            &worker_adm,
        ))
    });

    // Wait until tenant-a's P1 call holds the sole non-P0 slot.
    entered.wait();

    // While tenant-a holds its 1 principal slot, a P0 call from tenant-a hits QuotaExceeded.
    let quota_resp = response_json(handle_request_body_with_admission(
        p0_req,
        5_000,
        b"tok-tenant-a",
        &auth,
        &policy,
        Some(slow_port.as_ref()),
        &live_admission,
    ));
    assert_eq!(quota_resp["result"]["isError"], true);
    assert_eq!(
        quota_resp["result"]["content"][0]["text"].as_str().unwrap(),
        r#"{"error":"QuotaExceeded"}"#
    );

    // Meanwhile, tenant-b's P1 call is rejected as Overloaded (non-P0 cap = 1 is full)...
    let non_p0_full = response_json(handle_request_body_with_admission(
        search_req,
        5_000,
        b"tok-tenant-b",
        &auth,
        &policy,
        Some(slow_port.as_ref()),
        &live_admission,
    ));
    assert_eq!(non_p0_full["result"]["isError"], true);
    let non_p0_payload: Value = serde_json::from_str(
        non_p0_full["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(non_p0_payload["error"], "Overloaded");

    // ...but tenant-b's P0 read_verified IS admitted into the P0 reserved slot!
    // (Returns opaque NotFound because mem-adm belongs to tenant-a, proving it passed admission.)
    let p0_reserved = response_json(handle_request_body_with_admission(
        p0_req,
        5_000,
        b"tok-tenant-b",
        &auth,
        &policy,
        Some(slow_port.as_ref()),
        &live_admission,
    ));
    assert_eq!(p0_reserved["result"]["isError"], true);
    assert_eq!(
        p0_reserved["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
        r#"{"error":"NotFound"}"#
    );

    // Sleep past codel_target_sojourn_ms before releasing the slow P1 worker so
    // automatic dispatch sojourn recording observes > target.
    std::thread::sleep(Duration::from_millis(25));
    {
        let (lock, cvar) = &*gate;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    let worker_resp = worker.join().unwrap();
    assert_eq!(worker_resp["result"]["isError"], false);

    // Now run a second slow dispatch after codel_interval_ms to prove automatic
    // CoDel drop activation purely from real dispatch sojourn timing.
    struct FixedDelayPort {
        inner: Arc<ProductionMemoryReadComposition>,
        delay: Duration,
    }
    impl bmcp_server::MemoryReadPort for FixedDelayPort {
        fn search_candidates(
            &self,
            request: bmcp_server::SearchCandidatesRequest,
        ) -> Result<bmcp_server::SearchCandidatesResponse, bmcp_server::MemoryReadPortError>
        {
            std::thread::sleep(self.delay);
            self.inner.read_port().search_candidates(request)
        }
        fn read_verified(
            &self,
            request: bmcp_server::ReadVerifiedRequest,
        ) -> Result<bmcp_server::ReadVerifiedResponse, bmcp_server::MemoryReadPortError> {
            self.inner.read_port().read_verified(request)
        }
    }

    let delay_port = FixedDelayPort {
        inner: Arc::clone(&comp_arc),
        delay: Duration::from_millis(25),
    };
    std::thread::sleep(Duration::from_millis(45));
    let _ = response_json(handle_request_body_with_admission(
        search_req,
        5_000,
        b"tok-tenant-a",
        &auth,
        &policy,
        Some(&delay_port),
        &live_admission,
    ));
    assert!(
        live_admission.is_codel_dropping(),
        "real slow dispatch sojourn must automatically enter CoDel dropping state"
    );
}

#[test]
fn tcp_codel_dropping_not_cleared_by_shed_rejected_malformed_or_invalid_arg_requests() {
    let db = TempDb::new("tcp-codel-sticky");
    {
        let mut store = SqliteMemoryStorage::open(&db.path).unwrap();
        seed_memory(
            &mut store,
            "tenant-a",
            "mem-codel-tcp",
            "ver-codel-tcp",
            "codel sticky tcp content",
            Some("prov-codel-tcp"),
            Some(ContentTrustState::new(
                ContentTrust::Trusted,
                TaintSet::clean(),
            )),
        );
    }

    let composition = Arc::new(ProductionMemoryReadComposition::open(&db.path).unwrap());
    let auth = Arc::new(MultiTenantAuth {
        now_ms: now_epoch_ms(),
    });
    let policy = Arc::new(TransportAuthPolicy {
        expected_audience: Some("bmcp-server".to_owned()),
        min_permission_epoch: Some(5),
        require_expiry: true,
        require_nonce: false,
        replay_guard: None,
    });
    let admission = Arc::new(RuntimeAdmissionController::new(AdmissionConfig {
        max_concurrency: 4,
        max_per_principal: 2,
        codel_target_sojourn_ms: 500,
        codel_interval_ms: 100,
        overload_retry_after_ms: 75,
    }));

    // Enter CoDel dropping state (sojourn > 500ms for >= 100ms).
    let t0 = Instant::now();
    admission.record_sojourn(Duration::from_millis(600), t0);
    admission.record_sojourn(Duration::from_millis(600), t0 + Duration::from_millis(120));
    assert!(admission.is_codel_dropping());

    struct CompositionPortAdapter(Arc<ProductionMemoryReadComposition>);
    impl bmcp_server::MemoryReadPort for CompositionPortAdapter {
        fn search_candidates(
            &self,
            request: bmcp_server::SearchCandidatesRequest,
        ) -> Result<bmcp_server::SearchCandidatesResponse, bmcp_server::MemoryReadPortError>
        {
            self.0.read_port().search_candidates(request)
        }
        fn read_verified(
            &self,
            request: bmcp_server::ReadVerifiedRequest,
        ) -> Result<bmcp_server::ReadVerifiedResponse, bmcp_server::MemoryReadPortError> {
            self.0.read_port().read_verified(request)
        }
    }

    let server = RunningServer::start_with_production_composition(
        ServerConfig::new("127.0.0.1:0"),
        auth,
        Arc::new(CompositionPortAdapter(composition)),
        policy,
        Arc::clone(&admission),
    )
    .expect("start production TCP server");
    let addr = server.local_addr();

    let send_line = |payload: &[u8]| -> Option<Value> {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.write_all(payload).unwrap();
        stream.write_all(b"\n").unwrap();
        let mut line = String::new();
        let n = BufReader::new(stream).read_line(&mut line).unwrap();
        if n == 0 {
            None
        } else {
            Some(serde_json::from_str(&line).expect("valid JSON response"))
        }
    };

    let search_req = b"AUTH tok-tenant-a\t{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"memory.search_candidates\",\"arguments\":{\"query\":\"codel\",\"limit\":5}}}";

    // (a) A shed non-P0 request over TCP must NOT clear CoDel dropping state.
    let shed_resp = send_line(search_req).expect("shed response");
    assert_eq!(shed_resp["result"]["isError"], true);
    let shed_payload: Value =
        serde_json::from_str(shed_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(shed_payload["error"], "Overloaded");
    assert_eq!(shed_payload["retry_after_ms"], 75);
    assert!(
        admission.is_codel_dropping(),
        "shed non-P0 request over TCP must not clear CoDel dropping state"
    );

    // (b) Unauthenticated, malformed, and non-tool TCP requests must NOT clear CoDel dropping state.
    let unauth_resp = send_line(
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memory.read_verified","arguments":{"candidate_id":"mem-codel-tcp|ver-codel-tcp"}}}"#,
    )
    .expect("unauth response");
    assert_eq!(unauth_resp["error"]["code"], -32602);
    assert!(
        admission.is_codel_dropping(),
        "unauthenticated TCP request must not clear CoDel dropping state"
    );

    let malformed_resp = send_line(b"{not-valid-json");
    assert!(malformed_resp.is_none());
    assert!(
        admission.is_codel_dropping(),
        "malformed TCP request must not clear CoDel dropping state"
    );

    let list_resp =
        send_line(b"AUTH tok-tenant-a\t{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}")
            .expect("tools/list response");
    assert!(list_resp["result"]["tools"].is_array());
    assert!(
        admission.is_codel_dropping(),
        "non-tool TCP request must not clear CoDel dropping state"
    );

    // (c) An invalid-argument P0 request over TCP must NOT clear CoDel dropping state.
    let invalid_p0_resp = send_line(
        b"AUTH tok-tenant-a\t{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"memory.read_verified\",\"arguments\":{}}}",
    )
    .expect("invalid-argument P0 response");
    assert_eq!(invalid_p0_resp["error"]["code"], -32602);
    assert!(
        admission.is_codel_dropping(),
        "invalid-argument P0 probe must not clear CoDel dropping state"
    );

    // Subsequent non-P0 request over TCP MUST STILL be shed.
    let still_shed = send_line(search_req).expect("still-shed response");
    assert_eq!(still_shed["result"]["isError"], true);
    let still_shed_payload: Value =
        serde_json::from_str(still_shed["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(still_shed_payload["error"], "Overloaded");
    assert!(admission.is_codel_dropping());

    // Finally, an admitted valid P0 call completing below target clears CoDel dropping state,
    // allowing subsequent non-P0 requests to succeed.
    let valid_p0_resp = send_line(
        b"AUTH tok-tenant-a\t{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"memory.read_verified\",\"arguments\":{\"candidate_id\":\"mem-codel-tcp|ver-codel-tcp\"}}}",
    )
    .expect("valid P0 response");
    assert_eq!(valid_p0_resp["result"]["isError"], false);
    assert!(
        !admission.is_codel_dropping(),
        "valid admitted P0 call completing below target should clear CoDel dropping state"
    );

    let recovered_resp = send_line(search_req).expect("recovered non-P0 response");
    assert_eq!(recovered_resp["result"]["isError"], false);

    server.shutdown().expect("shutdown server");
}
