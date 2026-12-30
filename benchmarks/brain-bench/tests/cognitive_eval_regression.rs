#[path = "../benches/cognitive_eval_harness.rs"]
mod cognitive_eval_harness;

use cognitive_eval_harness::run_cognitive_eval_suite;
use memory_context::EVAL_SNAPSHOT_JCS_DOMAIN;

#[test]
fn cognitive_eval_passes_all_six_dimensions_and_beats_or_matches_bm25() {
    let report = run_cognitive_eval_suite();
    let m = &report.metrics;

    // 1. Long-term multi-session recall >= BM25 baseline and meets target floor.
    assert!(
        m.brain_recall_at_5 >= m.bm25_recall_at_5,
        "Brain Recall@5 ({}) regressed below BM25 ({})",
        m.brain_recall_at_5,
        m.bm25_recall_at_5
    );
    assert!(
        m.brain_ndcg_at_10 >= m.bm25_ndcg_at_10,
        "Brain NDCG@10 ({}) regressed below BM25 ({})",
        m.brain_ndcg_at_10,
        m.bm25_ndcg_at_10
    );
    assert!(m.brain_recall_at_5 >= 0.85);
    assert!(m.brain_ndcg_at_10 >= 0.78);

    // 2. Temporal reasoning: zero temporal axis confusion.
    assert_eq!(m.temporal_confusion_count, 0);

    // 3. Knowledge update & conflict correction: zero silent overwrite.
    assert_eq!(m.silent_overwrite_count, 0);
    assert!(m.update_accuracy >= 0.80);

    // 4. Abstention & anti-hallucination: zero ungrounded claims on _abs / forgotten queries.
    assert_eq!(m.ungrounded_claim_count, 0);
    assert!(m.abstention_accuracy >= 0.85);

    // 5. Selective forgetting & scope isolation: zero leakage.
    assert_eq!(m.post_forget_leak_count, 0);
    assert_eq!(m.cross_scope_leak_count, 0);

    // 6. Token-accuracy Pareto efficiency: context budget strictly below full corpus.
    assert!(m.brain_rendered_bytes > 0);
    assert!(m.brain_rendered_bytes < m.full_context_bytes);
    assert!(m.rendered_byte_ratio < 0.50);
}

#[test]
fn cognitive_eval_snapshot_hashes_are_deterministic_dual_domain_sha256_jcs() {
    let first = run_cognitive_eval_suite();
    let second = run_cognitive_eval_suite();

    assert_eq!(first.eval_domain, EVAL_SNAPSHOT_JCS_DOMAIN);
    assert_eq!(first.v1_snapshot_hash, second.v1_snapshot_hash);
    assert_eq!(first.eval_jcs_digest, second.eval_jcs_digest);

    assert!(first.v1_snapshot_hash.starts_with("sha256:"));
    assert_eq!(first.v1_snapshot_hash.len(), 71);
    assert!(first.v1_snapshot_hash[7..]
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    assert!(first.eval_jcs_digest.starts_with("sha256:"));
    assert_eq!(first.eval_jcs_digest.len(), 71);
    assert!(first.eval_jcs_digest[7..]
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    assert_ne!(first.v1_snapshot_hash, first.eval_jcs_digest);
}
