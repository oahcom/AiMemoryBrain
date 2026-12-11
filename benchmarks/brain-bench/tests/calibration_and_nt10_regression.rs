#[path = "../benches/calibration/mod.rs"]
mod calibration;

use calibration::{
    analyze_significance, assess_stability, benchmark_scope, capture, capture_with_model,
    classify_effect_magnitude, collect_significance_samples, enforce_not_unstable,
    enforce_stability, next_id, summarize_confidence_interval, t_critical_95, wal_file_len,
    write_fixture, write_fixture_with_canary, EffectMagnitude, StabilityVerdict, TemporaryDatabase,
    FIXED_DIGEST, MINIMUM_REPETITIONS, SIGNIFICANCE_SAMPLE_COUNT,
};
use memory_context::conversation::RotationLimits;
use memory_context::orthogonal::cache_policy::{
    apply_cache_policy_turns, CachePolicy, ConversationLayoutAction,
};
use memory_domain::conversation::{
    AssistantMessage, AssistantSegment, ConversationTurn, UserMessage,
};
use memory_domain::OpaqueId;
use memory_storage::MemoryStorage;
use std::sync::{Arc, Barrier};
use std::time::Duration;

#[test]
fn environment_fingerprint_reports_real_sqlite_version_and_optional_model_metadata() {
    // Ensure memory-storage-sqlite is referenced so libsqlite3 is linked into this test binary.
    let db = TemporaryDatabase::new("env-sqlite-ver");
    let _storage = db.open_storage().expect("open SQLite storage");

    let fp = capture();
    let sqlite_ver = fp
        .sqlite_version
        .as_deref()
        .expect("sqlite_version must be populated from linked SQLite runtime");
    assert!(
        sqlite_ver.starts_with("3."),
        "expected SQLite 3.x runtime version, got {sqlite_ver:?}"
    );
    assert!(fp.rustc_version.is_some());

    let with_model = capture_with_model(
        Some("  gemini-2.5-pro  ".to_owned()),
        Some("rev-2026-12-11".to_owned()),
    );
    assert_eq!(with_model.model_id.as_deref(), Some("gemini-2.5-pro"));
    assert_eq!(
        with_model.model_revision.as_deref(),
        Some("rev-2026-12-11")
    );

    let blank_model = capture_with_model(Some("   ".to_owned()), Some(String::new()));
    assert_eq!(blank_model.model_id, None);
    assert_eq!(blank_model.model_revision, None);
}

#[test]
fn stability_gate_fails_closed_on_unstable_and_insufficient_samples() {
    let stable_samples = vec![
        Duration::from_micros(1000),
        Duration::from_micros(1010),
        Duration::from_micros(995),
        Duration::from_micros(1005),
        Duration::from_micros(1000),
    ];
    let stable_verdict = assess_stability(&stable_samples);
    assert_eq!(stable_verdict, StabilityVerdict::Stable);
    assert!(enforce_stability("test/stable", &stable_verdict).is_ok());
    assert!(enforce_not_unstable("test/stable", &stable_verdict).is_ok());

    let unstable_samples = vec![
        Duration::from_micros(500),
        Duration::from_micros(1000),
        Duration::from_micros(1500),
        Duration::from_micros(2500),
        Duration::from_micros(4000),
    ];
    let unstable_verdict = assess_stability(&unstable_samples);
    assert!(
        matches!(unstable_verdict, StabilityVerdict::Unstable { .. }),
        "expected Unstable verdict, got {unstable_verdict:?}"
    );
    assert!(
        enforce_stability("test/unstable", &unstable_verdict).is_err(),
        "enforce_stability must fail closed on Unstable"
    );
    assert!(
        enforce_not_unstable("test/unstable", &unstable_verdict).is_err(),
        "enforce_not_unstable must fail closed on Unstable"
    );

    let short_samples = vec![Duration::from_micros(1000); MINIMUM_REPETITIONS - 1];
    let insufficient_verdict = assess_stability(&short_samples);
    assert_eq!(
        insufficient_verdict,
        StabilityVerdict::InsufficientSamples {
            have: MINIMUM_REPETITIONS - 1,
            need: MINIMUM_REPETITIONS,
        }
    );
    assert!(
        enforce_stability("test/insufficient", &insufficient_verdict).is_err(),
        "strict enforce_stability must fail closed on InsufficientSamples"
    );
    assert!(enforce_not_unstable("test/insufficient", &insufficient_verdict).is_ok());
}

#[test]
fn significance_analysis_consumes_significance_sample_count_with_ci_and_effect_size() {
    let baseline: Vec<Duration> = (0..SIGNIFICANCE_SAMPLE_COUNT)
        .map(|i| Duration::from_nanos(10_000 + ((i % 10) as u64) * 50))
        .collect();
    let candidate: Vec<Duration> = (0..SIGNIFICANCE_SAMPLE_COUNT)
        .map(|i| Duration::from_nanos(12_000 + ((i % 10) as u64) * 50))
        .collect();

    let report = analyze_significance(&baseline, &candidate, SIGNIFICANCE_SAMPLE_COUNT)
        .expect("significance report");
    assert_eq!(report.required_sample_count, 1000);
    assert!(report.meets_significance_sample_count);
    assert_eq!(report.baseline.sample_count, SIGNIFICANCE_SAMPLE_COUNT);
    assert_eq!(report.candidate.sample_count, SIGNIFICANCE_SAMPLE_COUNT);
    assert!(report.baseline.ci_95_lower_ns <= report.baseline.mean_ns);
    assert!(report.baseline.mean_ns <= report.baseline.ci_95_upper_ns);
    assert!(report.candidate.ci_95_lower_ns <= report.candidate.mean_ns);
    assert!(report.candidate.mean_ns <= report.candidate.ci_95_upper_ns);
    assert!(report.statistically_distinct_95);
    assert!(report.effect_size.cohens_d > 0.8);
    assert_eq!(report.effect_size.magnitude, EffectMagnitude::Large);
    assert!(report.effect_size.relative_delta_pct > 15.0);

    // Under-sampled arms must explicitly flag meets_significance_sample_count = false.
    let under_sampled =
        analyze_significance(&baseline[..50], &candidate[..50], SIGNIFICANCE_SAMPLE_COUNT)
            .expect("under-sampled report");
    assert!(!under_sampled.meets_significance_sample_count);
}

#[test]
fn od03_cache_policy_balanced_significance_sampling_and_default_contract() {
    assert_eq!(CachePolicy::default(), CachePolicy::Balanced);
    assert!(CachePolicy::Balanced.layout().stable_prefix_required);

    let turns: Vec<ConversationTurn> = (0..8usize)
        .map(|idx| {
            ConversationTurn::new(
                UserMessage::new(format!("turn user payload {idx}")),
                AssistantMessage::new(vec![AssistantSegment::Text(format!(
                    "turn assistant reply {idx}"
                ))]),
            )
        })
        .collect();
    let limits = RotationLimits { max_turns: 4 };

    let balanced_samples = collect_significance_samples(|| {
        let outcome = apply_cache_policy_turns(CachePolicy::Balanced, turns.clone(), &limits);
        assert_eq!(outcome.policy, CachePolicy::Balanced);
        assert_eq!(
            outcome.action,
            ConversationLayoutAction::PrefixPreservingWindow
        );
        Ok(())
    })
    .expect("collect Balanced significance samples");

    let high_cache_samples = collect_significance_samples(|| {
        let outcome = apply_cache_policy_turns(CachePolicy::HighCache, turns.clone(), &limits);
        assert_eq!(outcome.policy, CachePolicy::HighCache);
        assert_eq!(outcome.action, ConversationLayoutAction::TailRotationOnly);
        Ok(())
    })
    .expect("collect HighCache significance samples");

    let report = analyze_significance(
        &balanced_samples,
        &high_cache_samples,
        SIGNIFICANCE_SAMPLE_COUNT,
    )
    .expect("OD-03 significance analysis");
    assert!(report.meets_significance_sample_count);
    assert_eq!(report.baseline.sample_count, SIGNIFICANCE_SAMPLE_COUNT);
    assert_eq!(report.candidate.sample_count, SIGNIFICANCE_SAMPLE_COUNT);
}

#[test]
fn nt10_5_with_read_snapshot_observes_real_wal_growth_and_snapshot_isolation() {
    let database = TemporaryDatabase::new("test-nt10-5");
    let scope = benchmark_scope();

    let mut setup_store = database.open_store().expect("open setup store");
    let seed_id = write_fixture(&mut setup_store, &next_id("seed"), &scope).expect("seed fixture");
    drop(setup_store);

    let reader_storage = database
        .open_read_only_storage()
        .expect("open read-only storage");
    let mut writer_store = database.open_store().expect("open writer store");

    let acquired = Arc::new(Barrier::new(2));
    let writes_done = Arc::new(Barrier::new(2));

    let post_name = next_id("post-snap");
    let post_id = OpaqueId::new(&post_name).expect("valid post id");

    let reader_acquired = acquired.clone();
    let reader_done = writes_done.clone();
    let reader_seed = seed_id.clone();
    let reader_post = post_id.clone();
    let reader_scope = scope.clone();

    let reader = std::thread::spawn(move || {
        reader_storage
            .with_read_snapshot(|snap| {
                assert!(snap
                    .read_current(&reader_seed, std::slice::from_ref(&reader_scope))
                    .expect("read seed in snapshot")
                    .is_some());
                reader_acquired.wait();
                reader_done.wait();
                assert!(
                    snap.read_current(&reader_post, std::slice::from_ref(&reader_scope))
                        .expect("read post-snapshot in held snapshot")
                        .is_none(),
                    "post-snapshot write must not leak into held read snapshot"
                );
            })
            .expect("with_read_snapshot succeeds");
    });

    acquired.wait();
    let wal_before = wal_file_len(database.path());
    write_fixture(&mut writer_store, &post_name, &scope).expect("write post-snapshot fixture");
    for idx in 0..6 {
        write_fixture(&mut writer_store, &next_id(&format!("burst-{idx}")), &scope)
            .expect("write WAL burst fixture");
    }
    let wal_during = wal_file_len(database.path());
    writes_done.wait();

    reader.join().expect("reader thread joined");

    assert!(
        wal_during > wal_before,
        "expected WAL growth while read snapshot was held (before={wal_before}, during={wal_during})"
    );
    assert!(writer_store
        .read_current(&post_id, std::slice::from_ref(&scope))
        .expect("read post-snapshot after release")
        .is_some());
}

#[test]
fn nt10_7_forget_t2_purges_l3_sqlite_wal_shm_canary_residue() {
    let database = TemporaryDatabase::new("test-nt10-7");
    let scope = benchmark_scope();
    let memory_name = next_id("t2-reg");
    let canary = format!("CANARY-TEST-NT10-7-{memory_name}-aa55");

    let mut storage = database.open_storage().expect("open storage");
    let memory_id = write_fixture_with_canary(&mut storage, &memory_name, &scope, &canary)
        .expect("seed canary fixture");

    let before = storage
        .canary_hits(canary.as_bytes())
        .expect("canary_hits before T1");
    assert!(before > 0, "canary must exist on disk before Forget");

    storage
        .forget_t1(&memory_id, FIXED_DIGEST, std::slice::from_ref(&scope))
        .expect("forget_t1");

    let outcome = storage
        .forget_t2(&memory_id, canary.as_bytes())
        .expect("forget_t2");
    assert_eq!(outcome.cleanup_state, "done");
    assert_eq!(outcome.canary_hits, 0);

    let after = storage
        .canary_hits(canary.as_bytes())
        .expect("canary_hits after T2");
    assert_eq!(after, 0, "L3 SQLite/WAL/SHM canary residue must be zero");
}

#[test]
fn small_sample_confidence_interval_uses_students_t_and_rejects_under_two_samples() {
    assert_eq!(summarize_confidence_interval(&[]), None);
    assert_eq!(
        summarize_confidence_interval(&[Duration::from_micros(100)]),
        None
    );

    // Verify exact lookup, fractional interpolation, and Cornish-Fisher tail.
    assert!((t_critical_95(1.0) - 12.706_204_736_174_694).abs() < 1e-9);
    assert!((t_critical_95(4.0) - 2.776_445_105_197_794).abs() < 1e-9);
    let mid_4_5 = t_critical_95(4.5);
    assert!(mid_4_5 < t_critical_95(4.0) && mid_4_5 > t_critical_95(5.0));
    assert!((t_critical_95(99.0) - 1.984_217).abs() < 1e-4);
    assert!((t_critical_95(999.0) - 1.962_341).abs() < 1e-5);

    // N = 5 => df = 4 => t_{0.975, 4} ≈ 2.776445105197794.
    let samples = [
        Duration::from_nanos(100),
        Duration::from_nanos(110),
        Duration::from_nanos(120),
        Duration::from_nanos(130),
        Duration::from_nanos(140),
    ];
    let ci = summarize_confidence_interval(&samples).expect("N=5 CI");
    assert_eq!(ci.sample_count, 5);
    assert!((ci.mean_ns - 120.0).abs() < 1e-9);
    // Sample std dev of [100, 110, 120, 130, 140] is sqrt(1000 / 4) = sqrt(250).
    let expected_sd = 250.0_f64.sqrt();
    let expected_se = expected_sd / 5.0_f64.sqrt();
    let expected_margin = 2.776_445_105_197_794 * expected_se;
    assert!((ci.std_dev_ns - expected_sd).abs() < 1e-9);
    assert!((ci.ci_95_lower_ns - (120.0 - expected_margin)).abs() < 1e-9);
    assert!((ci.ci_95_upper_ns - (120.0 + expected_margin)).abs() < 1e-9);
}

#[test]
fn welch_satterthwaite_small_n_significance_zero_variance_and_nan_guards() {
    // N < 2 arms must return Err.
    assert!(analyze_significance(
        &[Duration::from_nanos(100)],
        &[Duration::from_nanos(100), Duration::from_nanos(110)],
        2
    )
    .is_err());
    assert!(analyze_significance(
        &[Duration::from_nanos(100), Duration::from_nanos(110)],
        &[Duration::from_nanos(100)],
        2
    )
    .is_err());

    // Small-N Welch-Satterthwaite test:
    // baseline = [100, 110, 120, 130, 140] -> mean=120, var=250, v_a=50
    // candidate = [122, 132, 142, 152, 162] -> mean=142, var=250, v_b=50
    // welch_se = sqrt(100) = 10, t_stat = 22 / 10 = 2.2.
    // df = (100)^2 / (2500/4 + 2500/4) = 8.0 => t_{0.975, 8} ≈ 2.3060.
    // Normal z = 1.96 would falsely flag distinct, but Student's t must not.
    let baseline = [
        Duration::from_nanos(100),
        Duration::from_nanos(110),
        Duration::from_nanos(120),
        Duration::from_nanos(130),
        Duration::from_nanos(140),
    ];
    let borderline_candidate = [
        Duration::from_nanos(122),
        Duration::from_nanos(132),
        Duration::from_nanos(142),
        Duration::from_nanos(152),
        Duration::from_nanos(162),
    ];
    let borderline = analyze_significance(&baseline, &borderline_candidate, 5)
        .expect("borderline small-N significance");
    assert!(!borderline.statistically_distinct_95);

    // Shift by 25ns -> t_stat = 2.5 > t_{0.975, 8} ≈ 2.3060 => distinct.
    let distinct_candidate = [
        Duration::from_nanos(125),
        Duration::from_nanos(135),
        Duration::from_nanos(145),
        Duration::from_nanos(155),
        Duration::from_nanos(165),
    ];
    let distinct = analyze_significance(&baseline, &distinct_candidate, 5)
        .expect("distinct small-N significance");
    assert!(distinct.statistically_distinct_95);

    // Zero-variance identical arms -> not distinct, Cohen's d = 0.0 (Negligible).
    let flat_a = [Duration::from_nanos(500); 5];
    let flat_same = [Duration::from_nanos(500); 5];
    let flat_same_report =
        analyze_significance(&flat_a, &flat_same, 5).expect("zero-variance identical arms");
    assert!(!flat_same_report.statistically_distinct_95);
    assert_eq!(flat_same_report.effect_size.cohens_d, 0.0);
    assert_eq!(
        flat_same_report.effect_size.magnitude,
        EffectMagnitude::Negligible
    );

    // Zero-variance distinct arms -> distinct, infinite Cohen's d (Large).
    let flat_shifted = [Duration::from_nanos(600); 5];
    let flat_shifted_report =
        analyze_significance(&flat_a, &flat_shifted, 5).expect("zero-variance shifted arms");
    assert!(flat_shifted_report.statistically_distinct_95);
    assert!(flat_shifted_report.effect_size.cohens_d.is_infinite());
    assert_eq!(
        flat_shifted_report.effect_size.magnitude,
        EffectMagnitude::Large
    );

    // NaN must never fall through to EffectMagnitude::Large.
    assert_eq!(classify_effect_magnitude(f64::NAN), EffectMagnitude::Negligible);
}
