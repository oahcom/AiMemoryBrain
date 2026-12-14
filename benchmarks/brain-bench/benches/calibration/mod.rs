//! Shared infrastructure for NT-10 offline calibration.
//!
//! Important:
//! - All tunable benchmark parameters live in this module.
//! - Values marked [待实测校准] are provisional measurement settings.
//! - They are not production defaults or approved SLA values.
//! - Unsupported scenarios must remain explicitly unsupported.

#![allow(dead_code)]
#![allow(unused_imports)]

use memory_domain::{
    Claim, EpistemicStatus, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
};
use memory_storage::{CommitRequest, MemoryStorage};
use memory_storage_sqlite::SqliteMemoryStorage;
use memory_store::{MemoryStore, RevisionWrite};

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

mod environment;
mod stability;

pub(super) use environment::{
    capture, capture_with_model, linked_sqlite_version, EnvironmentFingerprint, MODEL_ID_ENV,
    MODEL_REVISION_ENV,
};
pub(super) use stability::{
    analyze_significance, assess_stability, classify_effect_magnitude, enforce_not_unstable,
    enforce_stability, summarize_confidence_interval, t_critical_95, ConfidenceInterval,
    EffectMagnitude, EffectSize, SignificanceReport, StabilityVerdict, MINIMUM_REPETITIONS,
    RELATIVE_MAD_THRESHOLD,
};

// -----------------------------------------------------------------------------
// Calibration parameters (18 O-13 harness-only parameters)
// -----------------------------------------------------------------------------
//
// These values only configure this benchmark harness.
// They do not establish production runtime defaults or SLAs.
//
// -----------------------------------------------------------------------------

/// Number of observations collected by the offline sampler.
pub const SAMPLE_COUNT: usize = 100; // [待实测校准]

/// Number of independently created tenant fixtures.
pub const TENANT_COUNT: usize = 16; // [待实测校准]

/// Number of scopes supplied to the oversized-scope scenario.
pub const HUGE_SCOPE_COUNT: usize = 256; // [待实测校准]

/// Number of reader observations in the concurrent Forget+Read scenario.
pub const CONCURRENT_READ_COUNT: usize = 32; // [待实测校准]

/// Number of concurrent participants in barrier-based scenarios.
pub const CONCURRENT_PARTICIPANTS: usize = 2; // [待实测校准]

/// Maximum number of indexed documents in future index calibration scenarios.
pub const INDEX_CANDIDATE_LIMIT: usize = 1000; // [待实测校准]

/// Candidate default for the thinking window.
pub const THINKING_WINDOW_K: usize = 3; // [待实测校准]

/// Candidate default for the ephemeral retention comparison.
pub const EPHEMERAL_K_TURN: usize = 3; // [待实测校准]

/// Candidate projection promotion threshold.
pub const PROJECTION_PROMOTE_AFTER_STEPS: u32 = 3; // [待实测校准]

/// Candidate projection demotion threshold.
pub const PROJECTION_DEMOTE_AT_DISAGREEMENTS: u32 = 2; // [待实测校准]

/// Candidate retrieval budget.
pub const RETRIEVAL_BUDGET: usize = 100; // [待实测校准]

/// Candidate context token budget.
pub const CONTEXT_TOKEN_BUDGET: usize = 8192; // [待实测校准]

/// Candidate operation timeout.
pub const OPERATION_TIMEOUT_MS: u64 = 5000; // [待实测校准]

/// Candidate T1 online Forget latency target.
pub const T1_LATENCY_TARGET_MS: u64 = 100; // [待实测校准]

/// Candidate T2 physical cleanup latency target.
pub const T2_LATENCY_TARGET_MS: u64 = 60000; // [待实测校准]

/// Candidate provider cache threshold.
pub const PROVIDER_CACHE_THRESHOLD: usize = 100; // [待实测校准]

/// Candidate minimum sample count for significance analysis.
pub const SIGNIFICANCE_SAMPLE_COUNT: usize = 1000; // [待实测校准]

/// Candidate P95 latency target.
pub const P95_TARGET_MS: u64 = 100; // [待实测校准]

// -----------------------------------------------------------------------------
// Shared fixture values
// -----------------------------------------------------------------------------

pub const FIXED_TIMESTAMP: &str = "2026-12-01T00:00:00Z";

pub const FIXED_DIGEST: &str =
    "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

// -----------------------------------------------------------------------------
// Scenario results
// -----------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct LatencySummary {
    pub sample_count: usize,
    pub total: Duration,
    pub minimum: Duration,
    pub maximum: Duration,
    pub p50: Duration,
    pub p95: Duration,
    pub p99: Duration,
    pub ci_95: Option<ConfidenceInterval>,
    pub stability: StabilityVerdict,
}

#[derive(Clone, Debug)]
pub enum ScenarioOutcome {
    Measured {
        scenario: &'static str,
        latency: LatencySummary,
    },

    Unsupported {
        scenario: &'static str,
        reason: &'static str,
    },

    Failed {
        scenario: &'static str,
        reason: String,
    },
}

impl ScenarioOutcome {
    pub fn unsupported(scenario: &'static str, reason: &'static str) -> Self {
        Self::Unsupported { scenario, reason }
    }

    pub fn failed(scenario: &'static str, reason: impl Into<String>) -> Self {
        Self::Failed {
            scenario,
            reason: reason.into(),
        }
    }
}

// -----------------------------------------------------------------------------
// Temporary SQLite database management
// -----------------------------------------------------------------------------

pub fn next_id(prefix: &str) -> String {
    let sequence = NEXT_ID.fetch_add(1, Ordering::Relaxed);

    format!("{prefix}-{sequence}")
}

pub fn database_path(label: &str) -> PathBuf {
    let sequence = NEXT_ID.fetch_add(1, Ordering::Relaxed);

    std::env::temp_dir().join(format!(
        "aimb-nt10-{}-{label}-{sequence}.sqlite",
        std::process::id(),
    ))
}

pub fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut sidecar = path.as_os_str().to_os_string();
    sidecar.push(suffix);
    PathBuf::from(sidecar)
}

pub fn wal_file_len(path: &Path) -> u64 {
    fs::metadata(sidecar_path(path, "-wal"))
        .map(|metadata| metadata.len())
        .unwrap_or(0)
}

pub fn remove_database(path: &Path) {
    let _ = fs::remove_file(path);

    for suffix in ["-wal", "-shm"] {
        let _ = fs::remove_file(sidecar_path(path, suffix));
    }
}

pub struct TemporaryDatabase {
    path: PathBuf,
}

impl TemporaryDatabase {
    pub fn new(label: &str) -> Self {
        Self {
            path: database_path(label),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn open_storage(&self) -> Result<SqliteMemoryStorage, String> {
        SqliteMemoryStorage::open(&self.path)
            .map_err(|error| format!("SQLite open failed: {error:?}"))
    }

    pub fn open_read_only_storage(&self) -> Result<SqliteMemoryStorage, String> {
        SqliteMemoryStorage::open_read_only(&self.path)
            .map_err(|error| format!("SQLite read-only open failed: {error:?}"))
    }

    pub fn open_store(&self) -> Result<MemoryStore<SqliteMemoryStorage>, String> {
        let storage = self.open_storage()?;

        Ok(MemoryStore::new(storage))
    }
}

impl Drop for TemporaryDatabase {
    fn drop(&mut self) {
        remove_database(&self.path);
    }
}

// -----------------------------------------------------------------------------
// Scope and tenant construction
// -----------------------------------------------------------------------------

pub fn scope_for_tenant(tenant: &str) -> ScopeRef {
    ScopeRef {
        scope_id: OpaqueId::new(format!("scope-{tenant}")).expect("valid scope identity"),
        scope_kind: ScopeKind::User,
        namespace_key: tenant.to_owned(),
    }
}

pub fn benchmark_scope() -> ScopeRef {
    scope_for_tenant("benchmark-user")
}

pub fn tenant_scopes(count: usize) -> Vec<ScopeRef> {
    (0..count)
        .map(|index| scope_for_tenant(&format!("tenant-{index}")))
        .collect()
}

// -----------------------------------------------------------------------------
// Memory fixture construction
// -----------------------------------------------------------------------------

pub fn write_fixture(
    store: &mut MemoryStore<SqliteMemoryStorage>,
    memory_id: &str,
    scope: &ScopeRef,
) -> Result<OpaqueId, String> {
    let id =
        OpaqueId::new(memory_id).map_err(|error| format!("invalid memory identity: {error:?}"))?;

    let version_id = OpaqueId::new(format!("version-{memory_id}"))
        .map_err(|error| format!("invalid version identity: {error:?}"))?;

    let memory = Memory::from_parts_unchecked(
        id.clone(),
        "fact".to_owned(),
        vec![scope.clone()],
        None,
        MemoryLifecycle::Active,
        "standard".to_owned(),
        "normal".to_owned(),
        FIXED_TIMESTAMP.to_owned(),
        FIXED_TIMESTAMP.to_owned(),
    );

    let revision = MemoryVersion {
        memory_version_id: version_id,
        memory_id: id.clone(),
        version_number: 1,
        parent_version_id: None,
        created_at: FIXED_TIMESTAMP.to_owned(),
        author_kind: "benchmark".to_owned(),
        change_reason: "initial".to_owned(),
        claims: Vec::new(),
        entity_refs: Vec::new(),
        relation_refs: Vec::new(),
        source_refs: Vec::new(),
        provenance_refs: Vec::new(),
        content_digest: FIXED_DIGEST.to_owned(),
        schema_version: "1".to_owned(),
    };

    store
        .create_memory(memory, std::slice::from_ref(scope))
        .map_err(|error| format!("create_memory failed: {error:?}"))?;

    store
        .write_revision(
            RevisionWrite {
                memory_id: id.clone(),
                expected_current_version: None,
                revision,
                idempotency_key: format!("revision-{memory_id}"),
                request_digest: FIXED_DIGEST.to_owned(),
            },
            std::slice::from_ref(scope),
        )
        .map_err(|error| format!("write_revision failed: {error:?}"))?;

    Ok(id)
}

/// Seeds a memory, version claim containing `canary`, and FTS5 entry for T2
/// physical-cleanup canary verification.
pub fn write_fixture_with_canary(
    storage: &mut SqliteMemoryStorage,
    memory_id: &str,
    scope: &ScopeRef,
    canary: &str,
) -> Result<OpaqueId, String> {
    let id =
        OpaqueId::new(memory_id).map_err(|error| format!("invalid memory identity: {error:?}"))?;
    let version_id = OpaqueId::new(format!("version-{memory_id}"))
        .map_err(|error| format!("invalid version identity: {error:?}"))?;
    let claim_id = OpaqueId::new(format!("claim-{memory_id}"))
        .map_err(|error| format!("invalid claim identity: {error:?}"))?;
    let subject_ref = OpaqueId::new(format!("subject-{memory_id}"))
        .map_err(|error| format!("invalid subject identity: {error:?}"))?;

    let memory = Memory::from_parts_unchecked(
        id.clone(),
        "fact".to_owned(),
        vec![scope.clone()],
        None,
        MemoryLifecycle::Active,
        "standard".to_owned(),
        "normal".to_owned(),
        FIXED_TIMESTAMP.to_owned(),
        FIXED_TIMESTAMP.to_owned(),
    );

    let version = MemoryVersion {
        memory_version_id: version_id.clone(),
        memory_id: id.clone(),
        version_number: 1,
        parent_version_id: None,
        created_at: FIXED_TIMESTAMP.to_owned(),
        author_kind: "benchmark".to_owned(),
        change_reason: "canary-seed".to_owned(),
        claims: vec![Claim {
            claim_id,
            subject_ref,
            predicate: "canary_payload".to_owned(),
            object_value: canary.to_owned(),
            polarity: "positive".to_owned(),
            epistemic_status: EpistemicStatus::Observed,
            confidence: None,
            temporal_ref: None,
            asserted_at: FIXED_TIMESTAMP.to_owned(),
            scope_refs: vec![scope.clone()],
            qualifiers: Vec::new(),
            evidence_refs: Vec::new(),
        }],
        entity_refs: Vec::new(),
        relation_refs: Vec::new(),
        source_refs: Vec::new(),
        provenance_refs: Vec::new(),
        content_digest: FIXED_DIGEST.to_owned(),
        schema_version: "1".to_owned(),
    };

    storage
        .create_memory(memory, std::slice::from_ref(scope))
        .map_err(|error| format!("create_memory failed: {error:?}"))?;

    storage
        .commit_version(
            CommitRequest {
                memory_id: id.clone(),
                expected_current_version: None,
                new_version: version,
                idempotency_key: format!("canary-commit-{memory_id}"),
                request_digest: FIXED_DIGEST.to_owned(),
            },
            std::slice::from_ref(scope),
        )
        .map_err(|error| format!("commit_version failed: {error:?}"))?;

    storage
        .upsert_fts5_entry(
            id.as_str(),
            version_id.as_str(),
            canary,
            std::slice::from_ref(scope),
        )
        .map_err(|error| format!("upsert_fts5_entry failed: {error:?}"))?;

    Ok(id)
}

// -----------------------------------------------------------------------------
// Concurrency helpers
// -----------------------------------------------------------------------------

pub fn concurrency_barrier() -> Arc<Barrier> {
    Arc::new(Barrier::new(CONCURRENT_PARTICIPANTS))
}

// -----------------------------------------------------------------------------
// Sampling, percentile, and significance collection
// -----------------------------------------------------------------------------

fn percentile(sorted: &[Duration], percentile: usize) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }

    let index = ((sorted.len() - 1) * percentile).div_ceil(100);

    sorted[index.min(sorted.len() - 1)]
}

fn summarize_observations(mut observations: Vec<Duration>, total: Duration) -> LatencySummary {
    let ci_95 = summarize_confidence_interval(&observations);
    let stability = assess_stability(&observations);

    observations.sort_unstable();
    let minimum = observations.first().copied().unwrap_or(Duration::ZERO);
    let maximum = observations.last().copied().unwrap_or(Duration::ZERO);

    LatencySummary {
        sample_count: observations.len(),
        total,
        minimum,
        maximum,
        p50: percentile(&observations, 50),
        p95: percentile(&observations, 95),
        p99: percentile(&observations, 99),
        ci_95,
        stability,
    }
}

/// Measure the duration returned by an operation across `sample_count`
/// observations, excluding setup performed before its internal timing boundary.
pub fn measure_operation_samples<F>(
    scenario: &'static str,
    sample_count: usize,
    mut operation: F,
) -> ScenarioOutcome
where
    F: FnMut() -> Result<Duration, String>,
{
    let mut observations = Vec::with_capacity(sample_count);

    for sample_index in 0..sample_count {
        match operation() {
            Ok(elapsed) => observations.push(elapsed),
            Err(error) => {
                return ScenarioOutcome::failed(
                    scenario,
                    format!("sample {sample_index} failed: {error}"),
                );
            }
        }
    }

    let total: Duration = observations.iter().copied().sum();
    let latency = summarize_observations(observations, total);

    ScenarioOutcome::Measured { scenario, latency }
}

/// Measure the duration returned by an operation across `SAMPLE_COUNT`
/// observations, excluding setup performed before its internal timing boundary.
pub fn measure_operation<F>(scenario: &'static str, operation: F) -> ScenarioOutcome
where
    F: FnMut() -> Result<Duration, String>,
{
    measure_operation_samples(scenario, SAMPLE_COUNT, operation)
}

/// Execute a deterministic offline operation repeatedly and calculate
/// latency percentiles using `std::time::Instant`.
///
/// The operation must perform its own fixture reset when it is stateful.
pub fn measure<F>(scenario: &'static str, mut operation: F) -> ScenarioOutcome
where
    F: FnMut() -> Result<(), String>,
{
    let mut observations = Vec::with_capacity(SAMPLE_COUNT);
    let total_start = Instant::now();

    for sample_index in 0..SAMPLE_COUNT {
        let start = Instant::now();

        if let Err(error) = operation() {
            return ScenarioOutcome::failed(
                scenario,
                format!("sample {sample_index} failed: {error}"),
            );
        }

        observations.push(start.elapsed());
    }

    let total = total_start.elapsed();
    let latency = summarize_observations(observations, total);

    ScenarioOutcome::Measured { scenario, latency }
}

/// Collects `SIGNIFICANCE_SAMPLE_COUNT` (1,000) raw duration samples for
/// two-arm confidence-interval and Cohen's d effect-size significance analysis.
pub fn collect_significance_samples<F>(mut operation: F) -> Result<Vec<Duration>, String>
where
    F: FnMut() -> Result<(), String>,
{
    let mut observations = Vec::with_capacity(SIGNIFICANCE_SAMPLE_COUNT);
    for sample_index in 0..SIGNIFICANCE_SAMPLE_COUNT {
        let started = Instant::now();
        operation()
            .map_err(|error| format!("significance sample {sample_index} failed: {error}"))?;
        observations.push(started.elapsed());
    }
    Ok(observations)
}
