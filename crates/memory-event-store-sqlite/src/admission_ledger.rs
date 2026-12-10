//! SQLite implementation of the V3 admission ledger capability port.
//!
//! Stage 2 of V3 #2180: the compiler's concrete AdmissionStore remains the
//! production implementation. This adapter is an independently usable
//! conformance implementation for tests and the subsequent migration.

use memory_event_store::admission::{
    AdmissionLedgerPort, AdmissionPortError, AdmissionTx, AttestationRow, AuthorizationDecisionRow,
    CanonicalCommitRow, DependencyEdgeRow, DependencyInsert, MetaRow, ProducerWorkRow,
    PublicationRow,
};
use memory_event_store::validate_identifier_str;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::path::Path;
use std::time::Duration;

fn storage_error(_: rusqlite::Error) -> AdmissionPortError {
    AdmissionPortError::StorageUnavailable
}

fn transaction_error(_: rusqlite::Error) -> AdmissionPortError {
    AdmissionPortError::TransactionAborted
}

fn is_constraint(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(code, _)
            if code.code == rusqlite::ErrorCode::ConstraintViolation
    )
}

fn insert_error(error: rusqlite::Error) -> AdmissionPortError {
    if is_constraint(&error) {
        AdmissionPortError::UniqueConflict
    } else {
        AdmissionPortError::StorageUnavailable
    }
}

fn validate_id(value: &str) -> Result<(), AdmissionPortError> {
    validate_identifier_str(value).map_err(|_| AdmissionPortError::TransactionAborted)
}

fn validate_json_str(value: &str) -> Result<(), AdmissionPortError> {
    if value.trim().is_empty() {
        return Err(AdmissionPortError::TransactionAborted);
    }
    serde_json::from_str::<serde_json::Value>(value)
        .map(|_| ())
        .map_err(|_| AdmissionPortError::TransactionAborted)
}

/// SQLite-backed admission ledger.
///
/// Opening a durable ledger applies the same WAL, FULL synchronous,
/// foreign-key, and five-second busy-timeout settings as AdmissionStore::open.
pub struct SqliteAdmissionLedger {
    connection: Connection,
}

impl SqliteAdmissionLedger {
    /// Open a durable WAL-backed admission database.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AdmissionPortError> {
        let connection = Connection::open(path).map_err(storage_error)?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(storage_error)?;
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=FULL;
                 PRAGMA foreign_keys=ON;
                 PRAGMA busy_timeout=5000;",
            )
            .map_err(storage_error)?;

        let mut ledger = Self { connection };
        ledger.initialize()?;
        Ok(ledger)
    }

    /// Open an isolated in-memory admission database.
    pub fn in_memory() -> Result<Self, AdmissionPortError> {
        let connection = Connection::open_in_memory().map_err(storage_error)?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(storage_error)?;
        connection
            .execute_batch(
                "PRAGMA synchronous=FULL;
                 PRAGMA foreign_keys=ON;
                 PRAGMA busy_timeout=5000;",
            )
            .map_err(storage_error)?;

        let mut ledger = Self { connection };
        ledger.initialize()?;
        Ok(ledger)
    }

    /// Begin the caller-owned, single immediate write transaction.
    ///
    /// This refuses to join an existing transaction. The returned guard
    /// commits only when commit(self) is explicitly called; dropping it
    /// rolls back through rusqlite's Transaction drop behavior.
    pub fn begin_immediate(&mut self) -> Result<AdmissionWriteTx<'_>, AdmissionPortError> {
        if !self.connection.is_autocommit() {
            return Err(AdmissionPortError::TransactionAborted);
        }

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(transaction_error)?;

        Ok(AdmissionWriteTx { transaction })
    }

    fn read_meta(&self) -> Result<MetaRow, AdmissionPortError> {
        self.connection
            .query_row(
                "SELECT fence_generation,protocol_sequence
                 FROM admission_meta WHERE singleton=1",
                [],
                |row| {
                    Ok(MetaRow {
                        fence_generation: row.get::<_, i64>(0)? as u64,
                        protocol_sequence: row.get::<_, i64>(1)? as u64,
                    })
                },
            )
            .optional()
            .map_err(storage_error)?
            .ok_or(AdmissionPortError::MissingRecord)
    }
}

/// Explicit transaction guard. No implicit commit occurs on drop.
pub struct AdmissionWriteTx<'a> {
    transaction: Transaction<'a>,
}

impl AdmissionWriteTx<'_> {
    /// Borrow the typed admission operations within this transaction.
    pub fn tx_mut(&mut self) -> &mut dyn AdmissionTx {
        self
    }

    /// Commit this transaction explicitly.
    pub fn commit(self) -> Result<(), AdmissionPortError> {
        self.transaction.commit().map_err(transaction_error)
    }
}

/// Private newtype: transaction access never escapes as a raw connection.
impl AdmissionTx for AdmissionWriteTx<'_> {
    fn producer_work(
        &self,
        work_item_id: &str,
    ) -> Result<Option<ProducerWorkRow>, AdmissionPortError> {
        self.transaction
            .query_row(
                "SELECT request_digest,request_json,receipt_json,state_json
                 FROM producer_work WHERE work_item_id=?1",
                [work_item_id],
                |row| {
                    Ok(ProducerWorkRow {
                        request_digest: row.get(0)?,
                        request_json: row.get(1)?,
                        receipt_json: row.get(2)?,
                        state_json: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(storage_error)
    }

    fn update_producer_work_state(
        &mut self,
        work_item_id: &str,
        state_json: &str,
    ) -> Result<(), AdmissionPortError> {
        validate_id(work_item_id)?;
        validate_json_str(state_json)?;
        let changed = self
            .transaction
            .execute(
                "UPDATE producer_work SET state_json=?1 WHERE work_item_id=?2",
                params![state_json, work_item_id],
            )
            .map_err(storage_error)?;

        if changed == 0 {
            return Err(AdmissionPortError::MissingRecord);
        }
        Ok(())
    }

    fn insert_producer_work(
        &mut self,
        work_item_id: &str,
        request_digest: &str,
        request_json: &str,
        state_json: &str,
    ) -> Result<u64, AdmissionPortError> {
        validate_id(work_item_id)?;
        validate_id(request_digest)?;
        validate_json_str(request_json)?;
        validate_json_str(state_json)?;
        self.transaction
            .execute(
                "INSERT INTO producer_work
                 (work_item_id,request_digest,request_json,receipt_json,state_json)
                 VALUES(?1,?2,?3,'',?4)",
                params![work_item_id, request_digest, request_json, state_json],
            )
            .map_err(insert_error)?;

        Ok(self.transaction.last_insert_rowid() as u64)
    }

    fn update_producer_work_receipt(
        &mut self,
        work_item_id: &str,
        receipt_json: &str,
    ) -> Result<(), AdmissionPortError> {
        validate_id(work_item_id)?;
        validate_json_str(receipt_json)?;
        let existing: Option<String> = self
            .transaction
            .query_row(
                "SELECT receipt_json FROM producer_work WHERE work_item_id=?1",
                [work_item_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage_error)?;
        let Some(existing_receipt) = existing else {
            return Err(AdmissionPortError::MissingRecord);
        };
        if !existing_receipt.trim().is_empty() {
            return Err(AdmissionPortError::UniqueConflict);
        }

        let changed = self
            .transaction
            .execute(
                "UPDATE producer_work SET receipt_json=?1 WHERE work_item_id=?2",
                params![receipt_json, work_item_id],
            )
            .map_err(storage_error)?;

        if changed == 0 {
            return Err(AdmissionPortError::MissingRecord);
        }
        Ok(())
    }

    fn producer_work_exists(&self, work_item_id: &str) -> Result<bool, AdmissionPortError> {
        self.transaction
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM producer_work WHERE work_item_id=?1
                 )",
                [work_item_id],
                |row| row.get(0),
            )
            .map_err(storage_error)
    }

    fn is_producer_registered(&self, producer_id: &str) -> Result<bool, AdmissionPortError> {
        self.transaction
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM producer_registry WHERE producer_id=?1
                 )",
                [producer_id],
                |row| row.get(0),
            )
            .map_err(storage_error)
    }

    fn dependency_by_id(
        &self,
        dependency_id: &str,
    ) -> Result<Option<DependencyEdgeRow>, AdmissionPortError> {
        self.transaction
            .query_row(
                "SELECT request_digest,request_json,receipt_json
                 FROM dependency_edges WHERE dependency_id=?1",
                [dependency_id],
                |row| {
                    Ok(DependencyEdgeRow {
                        request_digest: row.get(0)?,
                        request_json: row.get(1)?,
                        receipt_json: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(storage_error)
    }

    fn dependency_edges_for_artifact(
        &self,
        artifact_ref: &str,
        artifact_version: &str,
    ) -> Result<Vec<DependencyEdgeRow>, AdmissionPortError> {
        let mut statement = self
            .transaction
            .prepare(
                "SELECT request_digest,request_json,receipt_json
                 FROM dependency_edges
                 WHERE artifact_ref=?1 AND artifact_version=?2
                 ORDER BY ledger_sequence ASC",
            )
            .map_err(storage_error)?;

        let rows = statement
            .query_map(params![artifact_ref, artifact_version], |row| {
                Ok(DependencyEdgeRow {
                    request_digest: row.get(0)?,
                    request_json: row.get(1)?,
                    receipt_json: row.get(2)?,
                })
            })
            .map_err(storage_error)?;

        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(storage_error)
    }

    fn insert_dependency(&mut self, row: DependencyInsert<'_>) -> Result<(), AdmissionPortError> {
        validate_id(row.dependency_id)?;
        validate_id(row.artifact_ref)?;
        validate_id(row.artifact_version)?;
        validate_id(row.work_item_id)?;
        validate_id(row.request_digest)?;
        validate_json_str(row.request_json)?;
        validate_json_str(row.receipt_json)?;
        self.transaction
            .execute(
                "INSERT INTO dependency_edges
                 (dependency_id,artifact_ref,artifact_version,work_item_id,
                  request_digest,request_json,receipt_json)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    row.dependency_id,
                    row.artifact_ref,
                    row.artifact_version,
                    row.work_item_id,
                    row.request_digest,
                    row.request_json,
                    row.receipt_json
                ],
            )
            .map_err(insert_error)?;
        Ok(())
    }

    fn meta(&self) -> Result<MetaRow, AdmissionPortError> {
        self.transaction
            .query_row(
                "SELECT fence_generation,protocol_sequence
                 FROM admission_meta WHERE singleton=1",
                [],
                |row| {
                    Ok(MetaRow {
                        fence_generation: row.get::<_, i64>(0)? as u64,
                        protocol_sequence: row.get::<_, i64>(1)? as u64,
                    })
                },
            )
            .optional()
            .map_err(storage_error)?
            .ok_or(AdmissionPortError::MissingRecord)
    }

    fn update_meta(
        &mut self,
        fence_generation: u64,
        protocol_sequence: u64,
    ) -> Result<(), AdmissionPortError> {
        if fence_generation > i64::MAX as u64 || protocol_sequence > i64::MAX as u64 {
            return Err(AdmissionPortError::TransactionAborted);
        }
        let current = self.meta()?;
        if fence_generation < current.fence_generation
            || protocol_sequence < current.protocol_sequence
        {
            return Err(AdmissionPortError::TransactionAborted);
        }

        let changed = self
            .transaction
            .execute(
                "UPDATE admission_meta
                 SET fence_generation=?1,protocol_sequence=?2
                 WHERE singleton=1",
                params![fence_generation as i64, protocol_sequence as i64],
            )
            .map_err(storage_error)?;

        if changed == 0 {
            return Err(AdmissionPortError::MissingRecord);
        }
        Ok(())
    }

    fn publication_by_id(
        &self,
        publication_id: &str,
    ) -> Result<Option<PublicationRow>, AdmissionPortError> {
        self.transaction
            .query_row(
                "SELECT request_digest,receipt_json
                 FROM publication_receipts WHERE publication_id=?1",
                [publication_id],
                |row| {
                    Ok(PublicationRow {
                        request_digest: row.get(0)?,
                        receipt_json: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(storage_error)
    }

    fn insert_publication(
        &mut self,
        publication_id: &str,
        artifact_ref: &str,
        artifact_version: &str,
        request_digest: &str,
        receipt_json: &str,
    ) -> Result<(), AdmissionPortError> {
        validate_id(publication_id)?;
        validate_id(artifact_ref)?;
        validate_id(artifact_version)?;
        validate_id(request_digest)?;
        validate_json_str(receipt_json)?;
        self.transaction
            .execute(
                "INSERT INTO publication_receipts
                 (publication_id,artifact_ref,artifact_version,request_digest,receipt_json)
                 VALUES(?1,?2,?3,?4,?5)",
                params![
                    publication_id,
                    artifact_ref,
                    artifact_version,
                    request_digest,
                    receipt_json
                ],
            )
            .map_err(insert_error)?;
        Ok(())
    }

    fn canonical_commit(
        &self,
        commit_id: &str,
    ) -> Result<Option<CanonicalCommitRow>, AdmissionPortError> {
        self.transaction
            .query_row(
                "SELECT issuer_id,subject_digest,issued_at,signature
                 FROM canonical_commits WHERE commit_id=?1",
                [commit_id],
                |row| {
                    Ok(CanonicalCommitRow {
                        issuer_id: row.get(0)?,
                        subject_digest: row.get(1)?,
                        issued_at: row.get(2)?,
                        signature: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(storage_error)
    }

    fn insert_canonical_commit(
        &mut self,
        commit_id: &str,
        issuer_id: &str,
        subject_digest: &str,
        issued_at: &str,
        signature: &str,
    ) -> Result<(), AdmissionPortError> {
        validate_id(commit_id)?;
        validate_id(issuer_id)?;
        validate_id(subject_digest)?;
        validate_id(issued_at)?;
        if !signature.is_empty() {
            validate_id(signature)?;
        }
        self.transaction
            .execute(
                "INSERT INTO canonical_commits
                 (commit_id,issuer_id,subject_digest,issued_at,signature)
                 VALUES(?1,?2,?3,?4,?5)",
                params![commit_id, issuer_id, subject_digest, issued_at, signature],
            )
            .map_err(insert_error)?;
        Ok(())
    }

    fn authorization_decision(
        &self,
        decision_id: &str,
    ) -> Result<Option<AuthorizationDecisionRow>, AdmissionPortError> {
        self.transaction
            .query_row(
                "SELECT issuer_id,subject_digest,issued_at,decision_kind,signature
                 FROM authorization_decisions WHERE decision_id=?1",
                [decision_id],
                |row| {
                    Ok(AuthorizationDecisionRow {
                        issuer_id: row.get(0)?,
                        subject_digest: row.get(1)?,
                        issued_at: row.get(2)?,
                        decision_kind: row.get(3)?,
                        signature: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(storage_error)
    }

    fn insert_authorization_decision(
        &mut self,
        decision_id: &str,
        issuer_id: &str,
        subject_digest: &str,
        issued_at: &str,
        decision_kind: &str,
        signature: &str,
    ) -> Result<(), AdmissionPortError> {
        validate_id(decision_id)?;
        validate_id(issuer_id)?;
        validate_id(subject_digest)?;
        validate_id(issued_at)?;
        validate_id(decision_kind)?;
        if !signature.is_empty() {
            validate_id(signature)?;
        }
        self.transaction
            .execute(
                "INSERT INTO authorization_decisions
                 (decision_id,issuer_id,subject_digest,issued_at,decision_kind,signature)
                 VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    decision_id,
                    issuer_id,
                    subject_digest,
                    issued_at,
                    decision_kind,
                    signature
                ],
            )
            .map_err(insert_error)?;
        Ok(())
    }

    fn attestation(
        &self,
        attestation_id: &str,
    ) -> Result<Option<AttestationRow>, AdmissionPortError> {
        self.transaction
            .query_row(
                "SELECT issuer_id,subject_digest,issued_at,signature
                 FROM i_attestations WHERE attestation_id=?1",
                [attestation_id],
                |row| {
                    Ok(AttestationRow {
                        issuer_id: row.get(0)?,
                        subject_digest: row.get(1)?,
                        issued_at: row.get(2)?,
                        signature: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(storage_error)
    }

    fn insert_attestation(
        &mut self,
        attestation_id: &str,
        issuer_id: &str,
        subject_digest: &str,
        issued_at: &str,
        signature: &str,
    ) -> Result<(), AdmissionPortError> {
        validate_id(attestation_id)?;
        validate_id(issuer_id)?;
        validate_id(subject_digest)?;
        validate_id(issued_at)?;
        if !signature.is_empty() {
            validate_id(signature)?;
        }
        self.transaction
            .execute(
                "INSERT INTO i_attestations
                 (attestation_id,issuer_id,subject_digest,issued_at,signature)
                 VALUES(?1,?2,?3,?4,?5)",
                params![
                    attestation_id,
                    issuer_id,
                    subject_digest,
                    issued_at,
                    signature
                ],
            )
            .map_err(insert_error)?;
        Ok(())
    }
}

impl AdmissionLedgerPort for SqliteAdmissionLedger {
    fn initialize(&mut self) -> Result<(), AdmissionPortError> {
        if !self.connection.is_autocommit() {
            return Err(AdmissionPortError::TransactionAborted);
        }
        crate::initialize_admission_schema(&self.connection).map_err(storage_error)
    }

    fn insert_producer(
        &mut self,
        producer_id: &str,
        registered_at: &str,
        registry_digest: &str,
    ) -> Result<(), AdmissionPortError> {
        validate_id(producer_id)?;
        validate_id(registered_at)?;
        validate_id(registry_digest)?;
        if !self.connection.is_autocommit() {
            return Err(AdmissionPortError::TransactionAborted);
        }
        self.connection
            .execute(
                "INSERT INTO producer_registry
                 (producer_id,registered_at,registry_digest)
                 VALUES(?1,?2,?3)",
                params![producer_id, registered_at, registry_digest],
            )
            .map_err(insert_error)?;
        Ok(())
    }

    fn is_producer_registered(&self, producer_id: &str) -> Result<bool, AdmissionPortError> {
        self.connection
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM producer_registry WHERE producer_id=?1
                 )",
                [producer_id],
                |row| row.get(0),
            )
            .map_err(storage_error)
    }

    fn producer_work(
        &self,
        work_item_id: &str,
    ) -> Result<Option<ProducerWorkRow>, AdmissionPortError> {
        self.connection
            .query_row(
                "SELECT request_digest,request_json,receipt_json,state_json
                 FROM producer_work WHERE work_item_id=?1",
                [work_item_id],
                |row| {
                    Ok(ProducerWorkRow {
                        request_digest: row.get(0)?,
                        request_json: row.get(1)?,
                        receipt_json: row.get(2)?,
                        state_json: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(storage_error)
    }

    fn producer_work_exists(&self, work_item_id: &str) -> Result<bool, AdmissionPortError> {
        self.connection
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM producer_work WHERE work_item_id=?1
                 )",
                [work_item_id],
                |row| row.get(0),
            )
            .map_err(storage_error)
    }

    fn dependency_edges_for_artifact(
        &self,
        artifact_ref: &str,
        artifact_version: &str,
    ) -> Result<Vec<DependencyEdgeRow>, AdmissionPortError> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT request_digest,request_json,receipt_json
                 FROM dependency_edges
                 WHERE artifact_ref=?1 AND artifact_version=?2
                 ORDER BY ledger_sequence ASC",
            )
            .map_err(storage_error)?;

        let rows = statement
            .query_map(params![artifact_ref, artifact_version], |row| {
                Ok(DependencyEdgeRow {
                    request_digest: row.get(0)?,
                    request_json: row.get(1)?,
                    receipt_json: row.get(2)?,
                })
            })
            .map_err(storage_error)?;

        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(storage_error)
    }

    fn producer_ledger_count(&self) -> Result<u64, AdmissionPortError> {
        let count: i64 = self
            .connection
            .query_row("SELECT COUNT(*) FROM producer_work", [], |row| row.get(0))
            .map_err(storage_error)?;
        Ok(count as u64)
    }

    fn dependency_ledger_count(&self) -> Result<u64, AdmissionPortError> {
        let count: i64 = self
            .connection
            .query_row("SELECT COUNT(*) FROM dependency_edges", [], |row| {
                row.get(0)
            })
            .map_err(storage_error)?;
        Ok(count as u64)
    }

    fn publication_receipt_count(&self) -> Result<u64, AdmissionPortError> {
        let count: i64 = self
            .connection
            .query_row("SELECT COUNT(*) FROM publication_receipts", [], |row| {
                row.get(0)
            })
            .map_err(storage_error)?;
        Ok(count as u64)
    }

    fn is_artifact_visible(
        &self,
        artifact_ref: &str,
        artifact_version: &str,
    ) -> Result<bool, AdmissionPortError> {
        let count: i64 = self
            .connection
            .query_row(
                "SELECT COUNT(*) FROM publication_receipts
                 WHERE artifact_ref=?1 AND artifact_version=?2",
                params![artifact_ref, artifact_version],
                |row| row.get(0),
            )
            .map_err(storage_error)?;
        Ok(count > 0)
    }

    fn publication_by_id(
        &self,
        publication_id: &str,
    ) -> Result<Option<PublicationRow>, AdmissionPortError> {
        self.connection
            .query_row(
                "SELECT request_digest,receipt_json
                 FROM publication_receipts WHERE publication_id=?1",
                [publication_id],
                |row| {
                    Ok(PublicationRow {
                        request_digest: row.get(0)?,
                        receipt_json: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(storage_error)
    }

    fn meta(&self) -> Result<MetaRow, AdmissionPortError> {
        self.read_meta()
    }

    fn canonical_commit(
        &self,
        commit_id: &str,
    ) -> Result<Option<CanonicalCommitRow>, AdmissionPortError> {
        self.connection
            .query_row(
                "SELECT issuer_id,subject_digest,issued_at,signature
                 FROM canonical_commits WHERE commit_id=?1",
                [commit_id],
                |row| {
                    Ok(CanonicalCommitRow {
                        issuer_id: row.get(0)?,
                        subject_digest: row.get(1)?,
                        issued_at: row.get(2)?,
                        signature: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(storage_error)
    }

    fn authorization_decision(
        &self,
        decision_id: &str,
    ) -> Result<Option<AuthorizationDecisionRow>, AdmissionPortError> {
        self.connection
            .query_row(
                "SELECT issuer_id,subject_digest,issued_at,decision_kind,signature
                 FROM authorization_decisions WHERE decision_id=?1",
                [decision_id],
                |row| {
                    Ok(AuthorizationDecisionRow {
                        issuer_id: row.get(0)?,
                        subject_digest: row.get(1)?,
                        issued_at: row.get(2)?,
                        decision_kind: row.get(3)?,
                        signature: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(storage_error)
    }

    fn attestation(
        &self,
        attestation_id: &str,
    ) -> Result<Option<AttestationRow>, AdmissionPortError> {
        self.connection
            .query_row(
                "SELECT issuer_id,subject_digest,issued_at,signature
                 FROM i_attestations WHERE attestation_id=?1",
                [attestation_id],
                |row| {
                    Ok(AttestationRow {
                        issuer_id: row.get(0)?,
                        subject_digest: row.get(1)?,
                        issued_at: row.get(2)?,
                        signature: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(storage_error)
    }

    fn with_immediate_tx<T, E, F>(&mut self, body: F) -> Result<T, E>
    where
        F: FnOnce(&mut dyn AdmissionTx) -> Result<T, E>,
        E: From<AdmissionPortError>,
    {
        let mut transaction = self.begin_immediate().map_err(E::from)?;

        let value = body(transaction.tx_mut())?;

        transaction.commit().map_err(E::from)?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_event_store::admission::AdmissionLedgerPort;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temporary_database_path(label: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "admission-ledger-{label}-{}-{nonce}.sqlite",
            std::process::id()
        ))
    }

    #[test]
    fn initialization_is_idempotent_and_seeds_meta() {
        let mut ledger = SqliteAdmissionLedger::in_memory().unwrap();

        ledger.initialize().unwrap();
        ledger.initialize().unwrap();

        assert_eq!(
            ledger.meta().unwrap(),
            MetaRow {
                fence_generation: 0,
                protocol_sequence: 0,
            }
        );
    }

    #[test]
    fn callback_error_rolls_back_all_transaction_writes() {
        let mut ledger = SqliteAdmissionLedger::in_memory().unwrap();

        let result: Result<(), AdmissionPortError> = ledger.with_immediate_tx(|tx| {
            tx.insert_producer_work("work-rollback", "digest", "{}", "{}")?;
            tx.insert_canonical_commit(
                "commit-rollback",
                "issuer",
                "subject",
                "2026-12-02T00:00:00Z",
                "signature",
            )?;
            Err(AdmissionPortError::MissingRecord)
        });

        assert_eq!(result, Err(AdmissionPortError::MissingRecord));
        assert_eq!(ledger.producer_ledger_count().unwrap(), 0);
        assert_eq!(ledger.canonical_commit("commit-rollback").unwrap(), None);
    }

    #[test]
    fn explicit_commit_persists_and_drop_without_commit_rolls_back() {
        let mut ledger = SqliteAdmissionLedger::in_memory().unwrap();

        {
            let mut transaction = ledger.begin_immediate().unwrap();
            transaction
                .tx_mut()
                .insert_producer_work("work-committed", "d1", "{}", "{}")
                .unwrap();
            transaction.commit().unwrap();
        }

        assert!(ledger.producer_work_exists("work-committed").unwrap());

        {
            let mut transaction = ledger.begin_immediate().unwrap();
            transaction
                .tx_mut()
                .insert_producer_work("work-dropped", "d2", "{}", "{}")
                .unwrap();
        }

        assert!(!ledger.producer_work_exists("work-dropped").unwrap());
    }

    #[test]
    fn duplicate_primary_and_unique_keys_are_unique_conflicts() {
        let mut ledger = SqliteAdmissionLedger::in_memory().unwrap();

        ledger
            .insert_producer("producer-1", "now", "digest")
            .unwrap();
        assert_eq!(
            ledger.insert_producer("producer-1", "later", "other"),
            Err(AdmissionPortError::UniqueConflict)
        );

        let result: Result<(), AdmissionPortError> = ledger.with_immediate_tx(|tx| {
            tx.insert_producer_work("work-1", "d1", "{}", "{}")?;
            assert_eq!(
                tx.insert_producer_work("work-1", "d2", "{}", "{}"),
                Err(AdmissionPortError::UniqueConflict)
            );
            Ok(())
        });
        result.unwrap();
    }

    #[test]
    fn absent_optional_reads_differ_from_required_meta_and_updates() {
        let mut ledger = SqliteAdmissionLedger::in_memory().unwrap();

        assert_eq!(ledger.producer_work("absent").unwrap(), None);
        assert_eq!(ledger.canonical_commit("absent").unwrap(), None);

        let mut transaction = ledger.begin_immediate().unwrap();
        assert_eq!(transaction.tx_mut().producer_work("absent").unwrap(), None);
        assert_eq!(
            transaction
                .tx_mut()
                .update_producer_work_state("absent", "{}"),
            Err(AdmissionPortError::MissingRecord)
        );
        transaction.commit().unwrap();

        ledger
            .connection
            .execute("DELETE FROM admission_meta WHERE singleton=1", [])
            .unwrap();
        assert_eq!(ledger.meta(), Err(AdmissionPortError::MissingRecord));
    }

    #[test]
    fn nested_begin_fails_closed() {
        let mut ledger = SqliteAdmissionLedger::in_memory().unwrap();

        ledger.connection.execute_batch("BEGIN").unwrap();
        assert_eq!(
            ledger.begin_immediate().err(),
            Some(AdmissionPortError::TransactionAborted)
        );
        ledger.connection.execute_batch("ROLLBACK").unwrap();
    }

    #[test]
    fn adapter_and_compiler_share_the_admission_schema() {
        let path = temporary_database_path("shared-schema");

        {
            let mut ledger = SqliteAdmissionLedger::open(&path).unwrap();
            ledger.initialize().unwrap();
            ledger
                .insert_producer("shared-producer", "now", "shared-digest")
                .unwrap();
        }

        let connection = Connection::open(&path).unwrap();
        let producer: (String, String, String) = connection
            .query_row(
                "SELECT producer_id,registered_at,registry_digest
                 FROM producer_registry WHERE producer_id=?1",
                ["shared-producer"],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();

        assert_eq!(
            producer,
            (
                "shared-producer".to_owned(),
                "now".to_owned(),
                "shared-digest".to_owned()
            )
        );

        let tables: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type='table' AND name IN (
                    'admission_meta',
                    'producer_registry',
                    'producer_work',
                    'dependency_edges',
                    'publication_receipts',
                    'canonical_commits',
                    'authorization_decisions',
                    'i_attestations'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();

        assert_eq!(tables, 8);

        drop(connection);
        fs::remove_file(path).unwrap();
    }
}
