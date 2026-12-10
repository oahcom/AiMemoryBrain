//! DDL and seed rows for the producer admission ledger.
//!
//! The admission ledger's physical shape lives here, next to the other SQLite
//! adapters, rather than inside `memory-compiler`. The compiler keeps the
//! business gate (`final_publication_gate` and friends); this crate keeps the
//! SQL (V3 #2180 / RT-19, stage 1 — schema handover, zero behaviour change).
//!
//! The SQL text, the statement order and the `admission_meta` seed row are
//! byte-identical to the copy that used to sit in `AdmissionStore::initialize`.
//! A change here is a data-format change, not a refactor: existing databases
//! were created from this exact string, and `IF NOT EXISTS` will silently
//! accept a drifted definition instead of migrating it.

use rusqlite::Connection;

/// Create the eight admission tables, their index, and the `admission_meta`
/// seed row on `connection`.
///
/// The connection is borrowed, not opened and not wrapped in a transaction: the
/// caller owns both, so the previous `execute_batch` boundary and the previous
/// error type are preserved. Re-running is a no-op (`IF NOT EXISTS` plus
/// `INSERT OR IGNORE`).
///
/// The seed row is initialisation data, not DDL, but it belongs to the same
/// initialisation step: a freshly created ledger without `(1, 0, 0)` would make
/// `observe_fence` fail on a database that looks correctly shaped.
pub fn initialize_admission_schema(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS admission_meta (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                fence_generation INTEGER NOT NULL CHECK(fence_generation>=0),
                protocol_sequence INTEGER NOT NULL CHECK(protocol_sequence>=0)
             );
             INSERT OR IGNORE INTO admission_meta(singleton,fence_generation,protocol_sequence) VALUES(1,0,0);
             CREATE TABLE IF NOT EXISTS producer_registry (
                producer_id TEXT PRIMARY KEY,
                registered_at TEXT NOT NULL,
                registry_digest TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS producer_work (
                ledger_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                work_item_id TEXT NOT NULL UNIQUE,
                request_digest TEXT NOT NULL,
                request_json TEXT NOT NULL,
                receipt_json TEXT NOT NULL,
                state_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS dependency_edges (
                ledger_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                dependency_id TEXT NOT NULL UNIQUE,
                artifact_ref TEXT NOT NULL,
                artifact_version TEXT NOT NULL,
                work_item_id TEXT NOT NULL,
                request_digest TEXT NOT NULL,
                request_json TEXT NOT NULL,
                receipt_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS dependency_artifact_idx
                ON dependency_edges(artifact_ref,artifact_version);
             CREATE TABLE IF NOT EXISTS publication_receipts (
                publication_id TEXT PRIMARY KEY,
                artifact_ref TEXT NOT NULL,
                artifact_version TEXT NOT NULL,
                request_digest TEXT NOT NULL,
                receipt_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS canonical_commits (
                commit_id       TEXT PRIMARY KEY NOT NULL,
                issuer_id       TEXT NOT NULL,
                subject_digest  TEXT NOT NULL,
                issued_at       TEXT NOT NULL,
                signature       TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS authorization_decisions (
                decision_id      TEXT PRIMARY KEY NOT NULL,
                issuer_id        TEXT NOT NULL,
                subject_digest   TEXT NOT NULL,
                issued_at        TEXT NOT NULL,
                decision_kind    TEXT NOT NULL,
                signature        TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS i_attestations (
                attestation_id   TEXT PRIMARY KEY NOT NULL,
                issuer_id        TEXT NOT NULL,
                subject_digest   TEXT NOT NULL,
                issued_at        TEXT NOT NULL,
                signature        TEXT NOT NULL
             );"
        )?;
    crate::migrations::check_and_stamp_admission_version(connection)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_the_eight_admission_tables_once_and_seeds_the_meta_row() {
        let connection = Connection::open_in_memory().unwrap();
        // Twice: the compiler calls this on every open, including on a database
        // that already carries the schema.
        initialize_admission_schema(&connection).unwrap();
        initialize_admission_schema(&connection).unwrap();

        let mut statement = connection
            .prepare(
                "SELECT name FROM sqlite_master
                 WHERE type='table' AND name NOT LIKE 'sqlite_%'
                 ORDER BY name",
            )
            .unwrap();
        let tables: Vec<String> = statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();

        assert_eq!(
            tables,
            vec![
                "admission_meta",
                "authorization_decisions",
                "canonical_commits",
                "dependency_edges",
                "i_attestations",
                "producer_registry",
                "producer_work",
                "publication_receipts",
            ]
        );

        let seed: (i64, i64) = connection
            .query_row(
                "SELECT fence_generation, protocol_sequence FROM admission_meta WHERE singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(seed, (0, 0));
    }
}
