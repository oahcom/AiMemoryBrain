# brain-bench

Offline performance and calibration harness for AiMemoryBrainArchitecture.

This package measures existing production APIs without modifying production
crates or introducing network dependencies.

The NT-10 benchmark suite is an initial calibration skeleton for issue #2184.

## 1. Scope

The first NT-10 batch covers nine required scenarios:

| ID | Scenario | Implementation | Status |
|---|---|---|---|
| NT-10.1 | Concurrent Forget + Read | Independent SQLite handles and concurrent threads | Implemented |
| NT-10.2 | Concurrent Forget + Index | SQLite FTS5 and Forget visibility gate | Implemented |
| NT-10.3 | Multi-tenant scan | Multiple tenant-scoped MemoryStore fixtures | Implemented |
| NT-10.4 | Oversized Scope | Large scope collection and MemoryStore read | Implemented |
| NT-10.5 | Long read transaction + WAL growth | Requires a production transaction/snapshot API | Unsupported |
| NT-10.6 | T1 online Forget latency | MemoryStore::forget_memory | Implemented |
| NT-10.7 | T2 physical cleanup latency | Requires a physical cleanup API and receipt | Unsupported |
| NT-10.8 | Power-loss / crash recovery | Requires crash injection and interrupted-transaction fixtures | Unsupported |
| NT-10.9 | Idempotent retry | Repeated Forget with identical reason digest | Implemented |

Unsupported scenarios are deliberately retained in the suite.

They must not be counted as passing tests or successful measurements.

## 2. Run

Run the NT-10 benchmark suite:

```bash
cargo bench -p brain-bench --bench nt10
```

The separate `core`, `concurrency`, and `nt10` targets are declared
independently in `Cargo.toml`; use `--bench nt10` to run the nine NT-10
scenarios documented above.
