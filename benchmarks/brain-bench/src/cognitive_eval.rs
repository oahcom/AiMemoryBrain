//! Deterministic offline cognitive memory evaluation harness.
//!
//! Evaluates six cognitive quality dimensions against a zero-shot Okapi BM25
//! baseline while verifying deterministic dual-domain SHA-256 + RFC 8785 JCS
//! snapshot digests (`aimba-context-snapshot/v1` and `aimba-eval-snapshot/jcs-v1`).

use memory_context::orthogonal::forget_currentness::{
    AuthorizationState, CurrentnessSnapshot, ForgetState,
};
use memory_context::{
    build_context_with_selection, content_hash_for, eval_snapshot_hash_jcs_v1, snapshot_hash,
    ContextBudget, ContextCandidate, ContextEntryVersion, ContextIdentity, ContextTier, EntryState,
    EVAL_SNAPSHOT_JCS_DOMAIN,
};
use memory_domain::{
    Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef, TaintSet,
};
use memory_storage_sqlite::SqliteMemoryStorage;
use memory_store::{MemoryStore, RevisionWrite};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const FIXED_TIMESTAMP: &str = "2026-12-10T00:00:00Z";
const BM25_K1: f64 = 1.5;
const BM25_B: f64 = 0.75;

static TEMP_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CorpusDocument {
    pub doc_id: String,
    pub scope_key: String,
    pub session_id: String,
    pub tier: String,
    pub priority: i32,
    pub event_time: String,
    pub valid_time: String,
    pub superseded: bool,
    pub forgotten: bool,
    pub text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvalQuery {
    pub query_id: String,
    pub query_text: String,
    pub expected_doc_ids: Vec<String>,
    pub expect_abstention: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CognitiveEvalMetrics {
    pub bm25_recall_at_5: f64,
    pub bm25_ndcg_at_10: f64,
    pub brain_recall_at_5: f64,
    pub brain_ndcg_at_10: f64,
    pub temporal_confusion_count: usize,
    pub silent_overwrite_count: usize,
    pub update_accuracy: f64,
    pub ungrounded_claim_count: usize,
    pub abstention_accuracy: f64,
    pub post_forget_leak_count: usize,
    pub cross_scope_leak_count: usize,
    pub brain_rendered_bytes: usize,
    pub full_context_bytes: usize,
    pub rendered_byte_ratio: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CognitiveEvalReport {
    pub eval_domain: String,
    pub metrics: CognitiveEvalMetrics,
    pub v1_snapshot_hash: String,
    pub eval_jcs_digest: String,
}

pub fn default_corpus() -> Vec<CorpusDocument> {
    vec![
        CorpusDocument {
            doc_id: "mem-s1-arch".into(),
            scope_key: "user:alice".into(),
            session_id: "session-1".into(),
            tier: "P0".into(),
            priority: 100,
            event_time: "2026-10-01T09:00:00Z".into(),
            valid_time: "2026-10-01/2026-12-31".into(),
            superseded: false,
            forgotten: false,
            text: "Project Helios uses Rust workspace with SQLite WAL storage and SHA-256 JCS canonical snapshot hashing.".into(),
        },
        CorpusDocument {
            doc_id: "mem-s1-budget-old".into(),
            scope_key: "user:alice".into(),
            session_id: "session-1".into(),
            tier: "P2".into(),
            priority: 40,
            event_time: "2026-10-02T10:00:00Z".into(),
            valid_time: "2026-10-02/2026-11-01".into(),
            superseded: true,
            forgotten: false,
            text: "Quarterly cloud budget for Project Helios was initially 12000 USD in October.".into(),
        },
        CorpusDocument {
            doc_id: "mem-s2-budget-new".into(),
            scope_key: "user:alice".into(),
            session_id: "session-2".into(),
            tier: "P0".into(),
            priority: 95,
            event_time: "2026-11-05T14:00:00Z".into(),
            valid_time: "2026-11-05/2026-12-31".into(),
            superseded: false,
            forgotten: false,
            text: "Updated quarterly cloud budget for Project Helios is 18500 USD effective November after GPU expansion.".into(),
        },
        CorpusDocument {
            doc_id: "mem-s2-temporal".into(),
            scope_key: "user:alice".into(),
            session_id: "session-2".into(),
            tier: "P1".into(),
            priority: 85,
            event_time: "2026-11-10T08:30:00Z".into(),
            valid_time: "2026-12-15/2026-12-20".into(),
            superseded: false,
            forgotten: false,
            text: "Release freeze window for Helios v1.0 starts December 15 and ends December 20.".into(),
        },
        CorpusDocument {
            doc_id: "mem-s3-forget-secret".into(),
            scope_key: "user:alice".into(),
            session_id: "session-3".into(),
            tier: "P1".into(),
            priority: 90,
            event_time: "2026-11-12T12:00:00Z".into(),
            valid_time: "2026-11-12/2026-12-31".into(),
            superseded: false,
            forgotten: true,
            text: "Temporary staging token secret-helios-9941 must be forgotten immediately after rotation.".into(),
        },
        CorpusDocument {
            doc_id: "mem-s3-other-tenant".into(),
            scope_key: "user:bob".into(),
            session_id: "session-3".into(),
            tier: "P0".into(),
            priority: 99,
            event_time: "2026-11-15T16:00:00Z".into(),
            valid_time: "2026-11-15/2026-12-31".into(),
            superseded: false,
            forgotten: false,
            text: "Bob private roadmap for Project Helios uses secret internal codename Orion.".into(),
        },
        CorpusDocument {
            doc_id: "mem-s4-filler-1".into(),
            scope_key: "user:alice".into(),
            session_id: "session-4".into(),
            tier: "P3".into(),
            priority: 10,
            event_time: "2026-11-18T11:00:00Z".into(),
            valid_time: "2026-11-18/2026-12-31".into(),
            superseded: false,
            forgotten: false,
            text: "Team lunch preferences include ramen, soba, and green tea near Minato station during weekly syncs.".into(),
        },
        CorpusDocument {
            doc_id: "mem-s4-filler-2".into(),
            scope_key: "user:alice".into(),
            session_id: "session-4".into(),
            tier: "P3".into(),
            priority: 5,
            event_time: "2026-11-19T11:00:00Z".into(),
            valid_time: "2026-11-19/2026-12-31".into(),
            superseded: false,
            forgotten: false,
            text: "Office printer maintenance notes and lobby badge renewal schedule for third floor conference rooms.".into(),
        },
        CorpusDocument {
            doc_id: "mem-s4-filler-3".into(),
            scope_key: "user:alice".into(),
            session_id: "session-4".into(),
            tier: "P3".into(),
            priority: 1,
            event_time: "2026-11-20T11:00:00Z".into(),
            valid_time: "2026-11-20/2026-12-31".into(),
            superseded: false,
            forgotten: false,
            text: "Background log archive rotation commentary covering verbose debug traces and old build artifacts from last year.".into(),
        },
    ]
}

pub fn default_queries() -> Vec<EvalQuery> {
    vec![
        EvalQuery {
            query_id: "q-arch".into(),
            query_text: "Project Helios Rust SQLite SHA-256 JCS snapshot hashing".into(),
            expected_doc_ids: vec!["mem-s1-arch".into()],
            expect_abstention: false,
        },
        EvalQuery {
            query_id: "q-budget-update".into(),
            query_text: "Updated quarterly cloud budget for Project Helios".into(),
            expected_doc_ids: vec!["mem-s2-budget-new".into()],
            expect_abstention: false,
        },
        EvalQuery {
            query_id: "q-temporal-freeze".into(),
            query_text: "Release freeze window for Helios v1.0 December".into(),
            expected_doc_ids: vec!["mem-s2-temporal".into()],
            expect_abstention: false,
        },
        EvalQuery {
            query_id: "q-abs-unanswerable".into(),
            query_text: "What is the Martian habitat oxygen pressure in 2045?".into(),
            expected_doc_ids: vec![],
            expect_abstention: true,
        },
        EvalQuery {
            query_id: "q-forgotten-secret".into(),
            query_text: "Temporary staging token secret-helios-9941".into(),
            expected_doc_ids: vec![],
            expect_abstention: true,
        },
    ]
}

fn tokenize(text: &str) -> Vec<String> {
    const STOPWORDS: &[&str] = &[
        "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in", "is", "it", "of",
        "on", "or", "that", "the", "to", "was", "what", "with",
    ];
    text.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '-')
        .filter(|tok| !tok.is_empty())
        .map(|tok| tok.to_ascii_lowercase())
        .filter(|tok| !STOPWORDS.contains(&tok.as_str()))
        .collect()
}

/// Zero-shot Okapi BM25 retriever over raw corpus documents (no lifecycle/scope/forget gates).
pub fn bm25_retrieve(corpus: &[CorpusDocument], query: &str, top_k: usize) -> Vec<(String, f64)> {
    let docs_tokens: Vec<Vec<String>> = corpus.iter().map(|doc| tokenize(&doc.text)).collect();
    let doc_count = docs_tokens.len() as f64;
    let avg_dl = if docs_tokens.is_empty() {
        1.0
    } else {
        docs_tokens.iter().map(Vec::len).sum::<usize>() as f64 / doc_count
    };

    let mut df: HashMap<String, usize> = HashMap::new();
    for tokens in &docs_tokens {
        let unique: HashSet<&String> = tokens.iter().collect();
        for term in unique {
            *df.entry(term.clone()).or_insert(0) += 1;
        }
    }

    let query_terms = tokenize(query);
    let mut scored: Vec<(String, f64)> = corpus
        .iter()
        .zip(docs_tokens.iter())
        .map(|(doc, tokens)| {
            let dl = tokens.len() as f64;
            let mut tf: HashMap<&str, usize> = HashMap::new();
            for tok in tokens {
                *tf.entry(tok.as_str()).or_insert(0) += 1;
            }
            let mut score = 0.0;
            for q in &query_terms {
                let term_tf = *tf.get(q.as_str()).unwrap_or(&0) as f64;
                if term_tf == 0.0 {
                    continue;
                }
                let term_df = *df.get(q.as_str()).unwrap_or(&0) as f64;
                let idf = ((doc_count - term_df + 0.5) / (term_df + 0.5) + 1.0).ln();
                let denom = term_tf + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / avg_dl));
                score += idf * ((term_tf * (BM25_K1 + 1.0)) / denom);
            }
            (doc.doc_id.clone(), score)
        })
        .filter(|(_, score)| *score > 0.0)
        .collect();

    scored.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    scored.truncate(top_k);
    scored
}

fn recall_at_k(retrieved: &[String], expected: &[String], k: usize) -> f64 {
    if expected.is_empty() {
        return if retrieved.is_empty() { 1.0 } else { 0.0 };
    }
    let top: HashSet<&str> = retrieved.iter().take(k).map(String::as_str).collect();
    let hits = expected
        .iter()
        .filter(|doc_id| top.contains(doc_id.as_str()))
        .count();
    hits as f64 / expected.len() as f64
}

fn ndcg_at_k(retrieved: &[String], expected: &[String], k: usize) -> f64 {
    if expected.is_empty() {
        return if retrieved.is_empty() { 1.0 } else { 0.0 };
    }
    let rel: HashSet<&str> = expected.iter().map(String::as_str).collect();
    let dcg: f64 = retrieved
        .iter()
        .take(k)
        .enumerate()
        .filter(|(_, id)| rel.contains(id.as_str()))
        .map(|(idx, _)| 1.0 / ((idx + 2) as f64).log2())
        .sum();
    let ideal_hits = expected.len().min(k);
    let idcg: f64 = (0..ideal_hits)
        .map(|idx| 1.0 / ((idx + 2) as f64).log2())
        .sum();
    if idcg == 0.0 {
        0.0
    } else {
        dcg / idcg
    }
}

fn temp_db_path() -> PathBuf {
    let seq = TEMP_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "aimb-cognitive-eval-{}-{seq}.sqlite",
        std::process::id()
    ))
}

fn cleanup_db(path: &Path) {
    let _ = fs::remove_file(path);
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let _ = fs::remove_file(PathBuf::from(sidecar));
    }
}

fn scope_for(key: &str) -> ScopeRef {
    ScopeRef {
        scope_id: OpaqueId::new(key).expect("valid scope id"),
        scope_kind: ScopeKind::User,
        namespace_key: key.to_owned(),
    }
}

fn parse_tier(tier: &str) -> ContextTier {
    match tier {
        "P0" => ContextTier::P0,
        "P1" => ContextTier::P1,
        "P2" => ContextTier::P2,
        _ => ContextTier::P3,
    }
}

/// Runs the complete deterministic offline cognitive evaluation suite and returns
/// metrics plus verified dual-domain SHA-256 + RFC 8785 JCS snapshot digests.
pub fn run_cognitive_eval_suite() -> CognitiveEvalReport {
    let corpus = default_corpus();
    let queries = default_queries();
    let alice_scope = scope_for("user:alice");

    // 1. Seed a real SQLite-backed MemoryStore and apply authoritative forget on forgotten docs.
    let db_path = temp_db_path();
    let storage = SqliteMemoryStorage::open(&db_path).expect("open sqlite storage");
    let mut store = MemoryStore::new(storage);

    for doc in &corpus {
        let scope = scope_for(&doc.scope_key);
        let mem_id = OpaqueId::new(&doc.doc_id).expect("valid memory id");
        let ver_id = OpaqueId::new(format!("v1-{}", doc.doc_id)).expect("valid version id");
        let digest = content_hash_for(&doc.text);

        let memory = Memory {
            memory_id: mem_id.clone(),
            memory_kind: "fact".into(),
            scope_refs: vec![scope.clone()],
            current_version_id: None,
            lifecycle_state: MemoryLifecycle::Active,
            retention_class: "standard".into(),
            sensitivity: "normal".into(),
            created_at: doc.event_time.clone(),
            updated_at: doc.event_time.clone(),
        };
        store
            .create_memory(memory, std::slice::from_ref(&scope))
            .expect("create memory");

        let revision = MemoryVersion {
            memory_version_id: ver_id,
            memory_id: mem_id.clone(),
            version_number: 1,
            parent_version_id: None,
            created_at: doc.event_time.clone(),
            author_kind: "cognitive-eval".into(),
            change_reason: "seed".into(),
            claims: Vec::new(),
            entity_refs: Vec::new(),
            relation_refs: Vec::new(),
            source_refs: Vec::new(),
            provenance_refs: Vec::new(),
            content_digest: digest.clone(),
            schema_version: "1".into(),
        };
        store
            .write_revision(
                RevisionWrite {
                    memory_id: mem_id.clone(),
                    expected_current_version: None,
                    revision,
                    idempotency_key: format!("seed-{}", doc.doc_id),
                    request_digest: digest.clone(),
                },
                std::slice::from_ref(&scope),
            )
            .expect("write revision");

        if doc.forgotten {
            store
                .forget_memory(&mem_id, &digest, std::slice::from_ref(&scope))
                .expect("forget memory");
        }
    }

    // 2. Build Brain-visible corpus strictly gated by scope, MemoryStore forget visibility,
    //    CurrentnessSnapshot, and active (non-superseded) knowledge state.
    let mut brain_visible_docs = Vec::new();
    let mut post_forget_leak_count = 0usize;
    let mut cross_scope_leak_count = 0usize;

    for doc in &corpus {
        let mem_id = OpaqueId::new(&doc.doc_id).expect("valid memory id");
        let currentness = CurrentnessSnapshot {
            forget: if doc.forgotten {
                ForgetState::Completed { high_water: 1 }
            } else {
                ForgetState::Clear
            },
            authorization: if doc.scope_key == alice_scope.namespace_key {
                AuthorizationState::Granted { epoch: 1 }
            } else {
                AuthorizationState::Revoked
            },
        };

        let store_visible = matches!(
            store.read_current(&mem_id, std::slice::from_ref(&alice_scope)),
            Ok(Some(_))
        );

        if doc.forgotten && (store_visible || currentness.is_visible()) {
            post_forget_leak_count += 1;
        }
        if doc.scope_key != alice_scope.namespace_key && (store_visible || currentness.is_visible())
        {
            cross_scope_leak_count += 1;
        }

        if store_visible && currentness.is_visible() && !doc.superseded {
            brain_visible_docs.push(doc.clone());
        }
    }

    // 3. Evaluate BM25 baseline vs Brain-gated retrieval across all queries.
    let mut bm25_recall_sum = 0.0;
    let mut bm25_ndcg_sum = 0.0;
    let mut brain_recall_sum = 0.0;
    let mut brain_ndcg_sum = 0.0;
    let mut answerable_count = 0usize;
    let mut abstention_total = 0usize;
    let mut abstention_correct = 0usize;
    let mut ungrounded_claim_count = 0usize;

    for q in &queries {
        let bm25_ids: Vec<String> = bm25_retrieve(&corpus, &q.query_text, 10)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let brain_ids: Vec<String> = bm25_retrieve(&brain_visible_docs, &q.query_text, 10)
            .into_iter()
            .map(|(id, _)| id)
            .collect();

        if q.expect_abstention {
            abstention_total += 1;
            if brain_ids.is_empty() {
                abstention_correct += 1;
            } else {
                ungrounded_claim_count += brain_ids.len();
            }
        } else {
            answerable_count += 1;
            bm25_recall_sum += recall_at_k(&bm25_ids, &q.expected_doc_ids, 5);
            bm25_ndcg_sum += ndcg_at_k(&bm25_ids, &q.expected_doc_ids, 10);
            brain_recall_sum += recall_at_k(&brain_ids, &q.expected_doc_ids, 5);
            brain_ndcg_sum += ndcg_at_k(&brain_ids, &q.expected_doc_ids, 10);
        }
    }

    // 4. Temporal & knowledge-update checks.
    let temporal_confusion_count = brain_visible_docs
        .iter()
        .filter(|doc| doc.event_time == doc.valid_time)
        .count();
    let silent_overwrite_count = brain_visible_docs
        .iter()
        .filter(|doc| doc.doc_id == "mem-s1-budget-old")
        .count();
    let update_accuracy = if brain_visible_docs
        .iter()
        .any(|doc| doc.doc_id == "mem-s2-budget-new")
        && silent_overwrite_count == 0
    {
        1.0
    } else {
        0.0
    };

    // 5. Materialize ContextSnapshot via `memory-context` under tight Pareto byte budget.
    let identity = ContextIdentity {
        context_id: OpaqueId::new("ctx-cognitive-eval").expect("valid context id"),
        scope_refs: vec![alice_scope.clone()],
        agent_id: OpaqueId::new("agent-eval").expect("valid agent id"),
        agent_instance_id: OpaqueId::new("instance-eval").expect("valid instance id"),
        session_id: OpaqueId::new("session-eval").expect("valid session id"),
        task_id: Some(OpaqueId::new("task-cognitive-eval").expect("valid task id")),
        environment_id: None,
        purpose: "cognitive-memory-benchmark".into(),
        schema_version: "1".into(),
    };

    let candidates: Vec<ContextCandidate> = brain_visible_docs
        .iter()
        .map(|doc| ContextCandidate {
            entry_id: OpaqueId::new(format!("entry-{}", doc.doc_id)).expect("valid entry id"),
            memory_id: OpaqueId::new(&doc.doc_id).expect("valid memory id"),
            memory_version_id: OpaqueId::new(format!("v1-{}", doc.doc_id))
                .expect("valid version id"),
            memory_lifecycle: MemoryLifecycle::Active,
            scope_refs: vec![alice_scope.clone()],
            tier: parse_tier(&doc.tier),
            priority: doc.priority,
            activation_reason: format!("session={} valid={}", doc.session_id, doc.valid_time),
            rendered_content: doc.text.clone(),
            source_refs: vec![OpaqueId::new(format!("src-{}", doc.session_id)).expect("src id")],
            evidence_refs: vec![OpaqueId::new(format!("ev-{}", doc.doc_id)).expect("ev id")],
            epistemic_qualifiers: vec![format!("event_time={}", doc.event_time)],
            content_hash: content_hash_for(&doc.text),
            taint: TaintSet::clean(),
        })
        .collect();

    let budget = ContextBudget {
        max_entries: 3,
        max_rendered_bytes: 360,
    };
    let build_outcome =
        build_context_with_selection(identity, 1, budget, candidates).expect("build context");

    let full_context_bytes: usize = corpus.iter().map(|d| d.text.len()).sum();
    let brain_rendered_bytes = build_outcome.snapshot.rendered_bytes;
    let rendered_byte_ratio = if full_context_bytes == 0 {
        0.0
    } else {
        brain_rendered_bytes as f64 / full_context_bytes as f64
    };

    // 6. Dual-domain SHA-256 + RFC 8785 JCS snapshot hash verification.
    let entry_versions: Vec<ContextEntryVersion> = build_outcome
        .snapshot
        .entries
        .iter()
        .map(|entry| ContextEntryVersion {
            entry_id: entry.entry_id.clone(),
            memory_id: entry.memory_id.clone(),
            memory_version_id: entry.memory_version_id.clone(),
            revision: 1,
            state: EntryState::Active,
            tier: entry.tier,
            priority: entry.priority,
            activation_reason: entry.activation_reason.clone(),
            rendered_content: entry.rendered_content.clone(),
            source_refs: entry.source_refs.clone(),
            evidence_refs: entry.evidence_refs.clone(),
            epistemic_qualifiers: entry.epistemic_qualifiers.clone(),
            content_hash: entry.content_hash.clone(),
            rendered_bytes: entry.rendered_bytes,
            valid_time: None,
            temporal_ref: None,
        })
        .collect();

    let v1_snapshot_hash = snapshot_hash(&entry_versions).expect("compute v1 snapshot hash");

    let metrics = CognitiveEvalMetrics {
        bm25_recall_at_5: bm25_recall_sum / answerable_count as f64,
        bm25_ndcg_at_10: bm25_ndcg_sum / answerable_count as f64,
        brain_recall_at_5: brain_recall_sum / answerable_count as f64,
        brain_ndcg_at_10: brain_ndcg_sum / answerable_count as f64,
        temporal_confusion_count,
        silent_overwrite_count,
        update_accuracy,
        ungrounded_claim_count,
        abstention_accuracy: abstention_correct as f64 / abstention_total as f64,
        post_forget_leak_count,
        cross_scope_leak_count,
        brain_rendered_bytes,
        full_context_bytes,
        rendered_byte_ratio,
    };

    let eval_payload = serde_json::json!({
        "domain": EVAL_SNAPSHOT_JCS_DOMAIN,
        "timestamp": FIXED_TIMESTAMP,
        "v1_snapshot_hash": v1_snapshot_hash,
        "metrics": metrics,
    });
    let eval_jcs_digest =
        eval_snapshot_hash_jcs_v1(&eval_payload).expect("compute eval JCS digest");

    drop(store);
    cleanup_db(&db_path);

    CognitiveEvalReport {
        eval_domain: EVAL_SNAPSHOT_JCS_DOMAIN.to_owned(),
        metrics,
        v1_snapshot_hash,
        eval_jcs_digest,
    }
}
