# NT-10 Reproducible Calibration Protocol and Pinned-Host Baseline

## 1. Purpose, O-13 Boundary, and OD-03 Ruling

This document defines the reproducible procedure for collecting and evaluating
NT-10 and `#2184` / `OD-03` calibration measurements and records the pinned-host
empirical baseline collected on `vm-43-ubuntu`.

Binding governance rulings:

- **O-13 (Provisional Parameter Boundary)**: All 18 parameters marked
  `[待实测校准]` in `benches/calibration/mod.rs` remain strictly harness-only
  configuration. They must never be promoted to public production API defaults
  or approved SLAs prior to dedicated quiet-host multi-run empirical closure.
- **OD-03 (Cache Policy Selection)**: `CachePolicy::Balanced` is the selected
  default provider-facing cache policy (`stable_prefix_required = true`,
  `tail_rotation_only = false`, `post_breakpoint_simplification = true`,
  `post_breakpoint_reordering = ReorderAllowance::Finite`), evaluated against
  `CachePolicy::HighCache` using `SIGNIFICANCE_SAMPLE_COUNT = 1000`.
- **L3 vs. L4 Forget Boundary**: `NT-10.7` (`forget_t2`) verifies **L3 SQLite
  artifact purge only** (main `.sqlite`, `-wal`, and `-shm` canary residue == 0
  after `PRAGMA secure_delete = ON`, FTS5 `secure-delete`, checkpoint, and
  `VACUUM`). It does not claim L4 storage-media or cryptographic key-destruction
  guarantees.

### All 18 O-13 Harness Parameters (`benches/calibration/mod.rs`)

| Parameter | Harness Candidate | Classification |
|---|---:|---|
| `SAMPLE_COUNT` | `100` | Harness-only; not a significance decision |
| `TENANT_COUNT` | `16` | Sweep/measure |
| `HUGE_SCOPE_COUNT` | `256` | Sweep/measure |
| `CONCURRENT_READ_COUNT` | `32` | Sweep/measure |
| `CONCURRENT_PARTICIPANTS` | `2` | Harness topology, not a production limit |
| `INDEX_CANDIDATE_LIMIT` | `1000` | Sweep/measure |
| `THINKING_WINDOW_K` | `3` | Candidate arm only |
| `EPHEMERAL_K_TURN` | `3` | Candidate arm only; not a selected retention policy |
| `PROJECTION_PROMOTE_AFTER_STEPS` | `3` | Candidate arm only |
| `PROJECTION_DEMOTE_AT_DISAGREEMENTS` | `2` | Candidate arm only |
| `RETRIEVAL_BUDGET` | `100` | Candidate arm only |
| `CONTEXT_TOKEN_BUDGET` | `8192` | Candidate arm only; no provider tokenizer evidence |
| `OPERATION_TIMEOUT_MS` | `5000` | Candidate arm only |
| `T1_LATENCY_TARGET_MS` | `100` | Target, not measured SLA |
| `T2_LATENCY_TARGET_MS` | `60000` | Target, not measured SLA |
| `PROVIDER_CACHE_THRESHOLD` | `100` | Candidate arm only; no live provider cache run |
| `SIGNIFICANCE_SAMPLE_COUNT` | `1000` | Consumed by `collect_significance_samples` / `analyze_significance` |
| `P95_TARGET_MS` | `100` | Target, not measured SLA |

## 2. Environment Fingerprint

The benchmark captures an `EnvironmentFingerprint` at startup (`calibration::capture()`)
and prints it to standard error. This fingerprint is diagnostic metadata, not a
cryptographic host attestation.

| Field | Source |
|---|---|
| `os` | `std::env::consts::OS` |
| `arch` | `std::env::consts::ARCH` |
| `cpu_count` | `std::thread::available_parallelism()` |
| `rustc_version` | Output of `rustc --version` |
| `sqlite_version` | Linked SQLite runtime version via `sqlite3_libversion()` (never hardcoded) |
| `model_id` | Optional provider model ID from `AIMB_MODEL_ID` (trimmed, `None` if unset/empty) |
| `model_revision` | Optional immutable provider model revision from `AIMB_MODEL_REVISION` (`None` if unset/empty) |
| `target_dir` | `CARGO_TARGET_DIR` when set, else `target` |
| `profile` | `PROFILE` env var or compile-time `PROFILE`, else `unknown` |

## 3. Fail-Closed Stability Gate and Significance Analysis

### Stability Gate (`benches/calibration/stability.rs`)

- Constants: `MINIMUM_REPETITIONS = 5`, `RELATIVE_MAD_THRESHOLD = 0.05` (`[待实测校准]`).
- Calculation:
  `RelativeMAD = median(|x_i - m|) / m`, where `m = median(x_1, ..., x_n)`.
- **Fail-Closed Enforcement**:
  - `enforce_stability(scenario, &verdict)` returns `Err` for both
    `StabilityVerdict::Unstable` and `StabilityVerdict::InsufficientSamples`.
  - `enforce_not_unstable(scenario, &verdict)` returns `Err` on
    `StabilityVerdict::Unstable` while permitting single-iteration `--test`
    smoke runs (`samples == 1`).
  - `benches/nt10.rs` terminates with exit status `1` whenever
    `StabilityVerdict::Unstable` is observed during Criterion measurement (or
    whenever `samples >= MINIMUM_REPETITIONS` fails `enforce_stability`). Unstable
    calibration runs never pass silently.

### Significance Analysis (`SIGNIFICANCE_SAMPLE_COUNT = 1000`)

`analyze_significance(baseline, candidate, SIGNIFICANCE_SAMPLE_COUNT)` computes:

- Two-sided 95% Student's t confidence interval (`mean_ns`, `median_ns`,
  `std_dev_ns`, `ci_95_lower_ns`, `ci_95_upper_ns`) for each arm via
  `t_critical_95((n - 1) as f64)` (exact table for `df = 1..=30` with linear
  interpolation for fractional `df`, Cornish-Fisher expansion for `df > 30`).
  `summarize_confidence_interval` returns `None` when `samples.len() < 2`.
- Pooled **Cohen's d** effect size (`cohens_d`), `relative_delta_pct`,
  `median_delta_ns`, and `EffectMagnitude` (`Negligible` `< 0.2`, `Small`
  `< 0.5`, `Medium` `< 0.8`, `Large` `>= 0.8`).
- Welch-Satterthwaite Student's t 95% distinctness (`statistically_distinct_95`,
  comparing `|mean_delta| / welch_se > t_critical_95(df)`) and explicit
  sample-count compliance (`meets_significance_sample_count`: both arms
  `>= 1000`).

## 4. NT-10 Scenario Coverage

All nine NT-10 scenarios are wired against production APIs:

| ID | Scenario | Wired Production Mechanism |
|---|---|---|
| NT-10.1 | Concurrent Forget + Read | Dual SQLite connections, barrier rendezvous, post-Forget non-resurrection check |
| NT-10.2 | Concurrent Forget + Index | SQLite FTS5 upsert racing `forget_memory`, post-Forget `StorageError::Forgotten` check |
| NT-10.3 | Multi-tenant scan | `TENANT_COUNT = 16` isolated `ScopeRef` namespaces |
| NT-10.4 | Oversized Scope | `HUGE_SCOPE_COUNT = 256` + owner scope visibility check |
| NT-10.5 | Long read transaction + WAL growth | `SqliteMemoryStorage::open_read_only` + `with_read_snapshot` held across 8-write burst; asserts snapshot isolation and real `-wal` file growth (`wal_during > wal_before`) |
| NT-10.6 | T1 online Forget latency | `MemoryStore::forget_memory` (setup excluded from timing) |
| NT-10.7 | T2 physical cleanup latency | `SqliteMemoryStorage::forget_t2` after `forget_t1`, asserting `cleanup_state == "done"`, `outcome.canary_hits == 0`, and independent `canary_hits == 0` across `.sqlite`/`-wal`/`-shm` (L3 SQLite artifact purge only) |
| NT-10.8 | Power-loss / crash recovery | Self-re-exec child process commits sequences `1..=3`, opens dirty `ActiveWriteTx` (`begin_write` + `upsert_fts5_entry_in_tx`), parent sends OS `SIGKILL` (`child.kill()`), then times `SqliteMemoryStorage::open` + `reconcile_recovery(&[1, 2, 3], RecoveryProfile::strict_local())` and verifies zero uncommitted FTS5 leakage |
| NT-10.9 | Idempotent retry | Repeated `forget_memory` with identical reason digest returns identical sequence |

## 5. Pinned-Host Empirical Baseline (`vm-43-ubuntu`, 2026-12-11)

### Host & Toolchain Fingerprint

- **Date (UTC)**: `2026-12-11`
- **Host**: `vm-43-ubuntu` (`Linux VM-0-9-ubuntu 7.0.0-30-generic #30-Ubuntu SMP PREEMPT_DYNAMIC x86_64`)
- **CPU**: `AMD EPYC 7K62 48-Core Processor` (4 vCPUs allocated, 1 socket, 4 cores, 1 thread/core, NUMA node 0)
- **Memory**: `3.6 GiB` RAM, `3.5 GiB` swap (shared development VM; ~2.5 GiB swap in use during run)
- **Filesystem**: `/dev/vda3` (69G root), `tmpfs` on `/tmp` (1.9G, used by `std::env::temp_dir()`)
- **Rust toolchain**: `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0 (3acc79c0c 2026-11-05)`, host `x86_64-unknown-linux-gnu`
- **Linked SQLite runtime**: `3.54.1` (reported dynamically by `EnvironmentFingerprint::sqlite_version`)
- **Model metadata**: `model_id = None`, `model_revision = None` (offline local storage/context run)
- **Target dir / profile**: `/home/ubuntu/.cargo-target-amb`, `bench` profile (`[optimized]`)

### NT-10 & OD-03 Measured Baseline (`cargo bench -p brain-bench --bench nt10 -- --noplot --test`)

| Scenario | Samples | p50 | p95 | p99 | Mean | 95% CI (Student's t) | In-Scenario Rel-MAD |
|---|---:|---:|---:|---:|---:|---|---:|
| `nt10/concurrent_forget_read` | 100 | 139.28 ms | 271.61 ms | 329.97 ms | 154.20 ms | `[142.92, 165.48] ms` | `0.2444` (`Unstable`) |
| `nt10/concurrent_forget_index` | 100 | 134.11 ms | 202.03 ms | 225.03 ms | 138.67 ms | `[131.72, 145.63] ms` | `0.1661` (`Unstable`) |
| `nt10/multi_tenant_scan` | 100 | 183.87 ms | 322.68 ms | 477.51 ms | 200.77 ms | `[187.10, 214.44] ms` | `0.2414` (`Unstable`) |
| `nt10/oversized_scope` | 100 | 79.86 ms | 243.00 ms | 354.42 ms | 96.90 ms | `[85.69, 108.11] ms` | `0.2500` (`Unstable`) |
| `nt10/long_read_transaction_wal` | 10 | 33.94 ms | 61.02 ms | 61.02 ms | 34.39 ms | `[25.68, 43.09] ms` | `0.1949` (`Unstable`) |
| `nt10/t1_online_forget_latency` | 100 | 1.78 ms | 8.33 ms | 10.07 ms | 2.51 ms | `[2.10, 2.92] ms` | `0.3798` (`Unstable`) |
| `nt10/t2_physical_cleanup_latency` | 10 | 22.96 ms | 63.99 ms | 63.99 ms | 26.09 ms | `[15.51, 36.67] ms` | `0.2604` (`Unstable`) |
| `nt10/crash_recovery` | 5 | 6.42 ms | 7.99 ms | 7.99 ms | 6.07 ms | `[3.97, 8.17] ms` | `0.2248` (`Unstable`) |
| `nt10/idempotent_retry` | 100 | 83.10 ms | 141.26 ms | 198.04 ms | 86.47 ms | `[80.69, 92.24] ms` | `0.2070` (`Unstable`) |

### OD-03 `CachePolicy::Balanced` Significance Comparison (`SIGNIFICANCE_SAMPLE_COUNT = 1000`)

- **Baseline (`CachePolicy::Balanced`)**: mean = `1,263.6 ns`, 95% CI = `[1,004.4, 1,522.7] ns` (`N = 1000`)
- **Comparison (`CachePolicy::HighCache`)**: mean = `39,488.7 ns`, 95% CI = `[0.0, 110,881.8] ns` (`N = 1000`, elevated variance from a shared-VM scheduling outlier)
- **Effect Size**: Cohen's d = `0.0470` (`EffectMagnitude::Negligible`), relative delta = `+3025.16%` (outlier-dominated), `statistically_distinct_95 = false`
- **Interpretation**: Locally, `CachePolicy::Balanced` adds no statistically significant overhead over `CachePolicy::HighCache` for turn-window policy evaluation (`N = 1000`). Provider-side KV cache hit-rate trade-offs require live provider replay with `AIMB_MODEL_ID` and `AIMB_MODEL_REVISION` populated.

### Core & Concurrency Criterion Baseline (`--noplot --sample-size 10 --warm-up-time 1 --measurement-time 1`)

| Target | Benchmark | Criterion 95% CI `[low, est, high]` |
|---|---|---|
| `core` | `memory_store/create_memory_and_write_revision` | `[2.8826 ms, 3.4986 ms, 3.8566 ms]` |
| `core` | `memory_store/read_current` | `[83.465 us, 108.87 us, 131.23 us]` |
| `core` | `memory_store/read_memory` | `[38.954 us, 42.834 us, 49.560 us]` |
| `core` | `memory_store/forget_memory` | `[4.6058 ms, 7.2541 ms, 10.473 ms]` |
| `core` | `memory_compiler/ingestion_single_event` | `[835.17 ns, 993.34 ns, 1.1086 us]` |
| `core` | `bmcp_server/tools_call` | `[10.561 us, 11.364 us, 12.626 us]` |
| `concurrency` | `concurrent_forget_vs_read/readers_1` | `[93.567 ms, 107.36 ms, 122.99 ms]` |
| `concurrency` | `concurrent_forget_vs_read/readers_3` | `[137.72 ms, 163.07 ms, 188.92 ms]` |
| `concurrency` | `multi_tenant_isolation/tenant_b_write_pressure` | `[174.18 ms, 207.06 ms, 241.19 ms]` |
| `concurrency` | `wal_long_reader/continuous_reader_write_latency` | `[152.45 ms, 188.58 ms, 239.07 ms]` |

### Calibration Assessment on `vm-43-ubuntu`

1. **Functional & latency findings**:
   - `T1` online Forget p95 (`8.33 ms`) is well below the provisional `100 ms` target.
   - `T2` L3 physical cleanup p95 (`63.99 ms`) with zero `.sqlite`/`-wal`/`-shm` canary residue is well below the provisional `60,000 ms` target.
   - Controlled `SIGKILL` crash recovery + `reconcile_recovery` p95 (`7.99 ms`) satisfies `RecoveryProfile::strict_local()` with zero lost committed sequences and zero uncommitted FTS5 leakage.
   - `with_read_snapshot` preserves snapshot isolation while accumulating measurable `-wal` growth under concurrent writes.
2. **Stability verdict**: Because `vm-43-ubuntu` is a shared 4-vCPU VM with concurrent background load and active swap, single-run relative MAD on SQLite `fsync` scenarios ranged from `0.1661` to `0.3798` (above the provisional `0.0500` threshold). In strict calibration mode, the harness **fails closed** on `Unstable` rather than silently accepting noisy runs. Accordingly, all 18 O-13 parameters remain `[待实测校准]` harness settings pending five independent quiet-host repetitions on an isolated calibration machine.

## 6. Reproducible Verification Commands

```bash
cargo test -p brain-bench --all-targets
cargo clippy -p brain-bench --all-targets -- -D warnings
cargo bench -p brain-bench --bench nt10 -- --noplot --test
cargo bench -p brain-bench --bench core -- --noplot --sample-size 10 --warm-up-time 1 --measurement-time 1
cargo bench -p brain-bench --bench concurrency -- --noplot --sample-size 10 --warm-up-time 1 --measurement-time 1
```
