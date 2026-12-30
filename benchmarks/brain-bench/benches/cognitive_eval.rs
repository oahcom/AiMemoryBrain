mod cognitive_eval_harness;

use cognitive_eval_harness::{
    bm25_retrieve, default_corpus, default_queries, run_cognitive_eval_suite,
};
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use memory_context::{
    content_hash_for, eval_snapshot_hash_jcs_v1, snapshot_hash, ContextEntryVersion, ContextTier,
    EntryState,
};
use memory_domain::OpaqueId;

fn bench_bm25_baseline(c: &mut Criterion) {
    let corpus = default_corpus();
    let queries = default_queries();

    c.bench_function("cognitive_eval/bm25_baseline_retrieval", |b| {
        b.iter(|| {
            for query in &queries {
                black_box(bm25_retrieve(
                    black_box(&corpus),
                    black_box(&query.query_text),
                    10,
                ));
            }
        });
    });
}

fn bench_full_cognitive_eval_suite(c: &mut Criterion) {
    c.bench_function("cognitive_eval/brain_six_dimension_suite", |b| {
        b.iter(|| {
            let report = black_box(run_cognitive_eval_suite());
            assert!(report.v1_snapshot_hash.starts_with("sha256:"));
            assert!(report.eval_jcs_digest.starts_with("sha256:"));
        });
    });
}

fn bench_dual_domain_snapshot_hashing(c: &mut Criterion) {
    let entries: Vec<ContextEntryVersion> = default_corpus()
        .into_iter()
        .map(|doc| ContextEntryVersion {
            entry_id: OpaqueId::new(format!("entry-{}", doc.doc_id)).unwrap(),
            memory_id: OpaqueId::new(&doc.doc_id).unwrap(),
            memory_version_id: OpaqueId::new(format!("v1-{}", doc.doc_id)).unwrap(),
            revision: 1,
            state: EntryState::Active,
            tier: ContextTier::P1,
            priority: doc.priority,
            activation_reason: doc.session_id,
            rendered_content: doc.text.clone(),
            source_refs: vec![OpaqueId::new("src-bench").unwrap()],
            evidence_refs: vec![],
            epistemic_qualifiers: vec![],
            content_hash: content_hash_for(&doc.text),
            rendered_bytes: doc.text.len(),
            valid_time: None,
            temporal_ref: None,
        })
        .collect();

    c.bench_function(
        "cognitive_eval/snapshot_hash_v1_and_jcs_verification",
        |b| {
            b.iter(|| {
                let v1 = snapshot_hash(black_box(&entries)).expect("v1 hash");
                let eval = eval_snapshot_hash_jcs_v1(black_box(&entries)).expect("eval jcs hash");
                black_box((v1, eval));
            });
        },
    );
}

criterion_group!(
    cognitive_eval,
    bench_bm25_baseline,
    bench_full_cognitive_eval_suite,
    bench_dual_domain_snapshot_hashing
);
criterion_main!(cognitive_eval);
