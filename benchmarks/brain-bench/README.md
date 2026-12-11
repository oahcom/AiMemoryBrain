# brain-bench

Offline performance and calibration harness for AiMemoryBrainArchitecture.

This package measures existing production APIs without modifying production
crates or introducing network dependencies.

## 1. Scope

The NT-10 benchmark suite covers all nine required scenarios plus the OD-03
`CachePolicy::Balanced` significance comparison (`SIGNIFICANCE_SAMPLE_COUNT = 1000`):

| ID | Scenario | Implementation | Status |
|---|---|---|---|
| NT-10.1 | Concurrent Forget + Read | Independent SQLite handles and concurrent threads | Implemented |
| NT-10.2 | Concurrent Forget + Index | SQLite FTS5 and Forget visibility gate | Implemented |
| NT-10.3 | Multi-tenant scan | Multiple tenant-scoped MemoryStore fixtures | Implemented |
| NT-10.4 | Oversized Scope | Large scope collection and MemoryStore read | Implemented |
| NT-10.5 | Long read transaction + WAL growth | `SqliteMemoryStorage::open_read_only` + `with_read_snapshot` + real `-wal` sizing | Implemented |
| NT-10.6 | T1 online Forget latency | `MemoryStore::forget_memory` | Implemented |
| NT-10.7 | T2 physical cleanup latency | `SqliteMemoryStorage::forget_t2` + L3 `.sqlite`/`-wal`/`-shm` canary verification | Implemented |
| NT-10.8 | Power-loss / crash recovery | Controlled child-process `SIGKILL` + `reconcile_recovery` | Implemented |
| NT-10.9 | Idempotent retry | Repeated Forget with identical reason digest | Implemented |
| OD-03 | `CachePolicy::Balanced` significance | `SIGNIFICANCE_SAMPLE_COUNT = 1000` with 95% CI and Cohen's d | Implemented |

See `CALIBRATION.md` for the fail-closed stability gate, environment fingerprint
(including dynamic `sqlite_version` and optional `AIMB_MODEL_ID` /
`AIMB_MODEL_REVISION`), and pinned-host baseline on `vm-43-ubuntu`.

## 2. Run

Run tests and lints:

```bash
cargo test -p brain-bench --all-targets
cargo clippy -p brain-bench --all-targets -- -D warnings
```

Run the NT-10 benchmark suite:

```bash
cargo bench -p brain-bench --bench nt10 -- --noplot
```

## 3. Cognitive Memory Evaluation Suite

The offline `cognitive_eval` target evaluates retrieval fidelity against an
Okapi BM25 baseline, temporal separation, knowledge update accuracy,
abstention on unanswerable/forgotten queries, selective forgetting and scope
isolation, context byte-budget Pareto efficiency, and deterministic dual-domain
SHA-256 + RFC 8785 JCS snapshot digests (`aimba-eval-snapshot/jcs-v1`):

```bash
cargo test -p brain-bench --test cognitive_eval_regression
cargo bench -p brain-bench --bench cognitive_eval -- --quick
```
