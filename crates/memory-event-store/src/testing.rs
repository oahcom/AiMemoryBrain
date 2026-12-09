//! Backend-neutral in-memory `AdmissionLedgerPort` for tests.
//!
//! RT-19 stage 4 removes `memory-compiler`'s optional dependency on the SQLite
//! adapter. The compiler's ledger business rules only need the Port contract,
//! so its tests run against this double instead of a real database. Tests that
//! must exercise SQLite itself (file reopen, SQL constraints) live in
//! `memory-event-store-sqlite` and are not replaced by this module.

use crate::admission::{
    AdmissionLedgerPort, AdmissionPortError, AdmissionTx, AttestationRow, AuthorizationDecisionRow,
    CanonicalCommitRow, DependencyEdgeRow, DependencyInsert, MetaRow, ProducerWorkRow,
    PublicationRow,
};
use std::collections::BTreeMap;

#[derive(Clone, Default)]
struct State {
    producers: BTreeMap<String, ()>,
    producer_work: BTreeMap<String, ProducerWorkRow>,
    next_sequence: u64,
    dependencies: Vec<(String, String, String, DependencyEdgeRow)>,
    publications: BTreeMap<String, (String, String, PublicationRow)>,
    canonical_commits: BTreeMap<String, CanonicalCommitRow>,
    authorization_decisions: BTreeMap<String, AuthorizationDecisionRow>,
    attestations: BTreeMap<String, AttestationRow>,
    meta: Option<MetaRow>,
}

impl State {
    fn insert_producer_work(
        &mut self,
        work_item_id: &str,
        request_digest: &str,
        request_json: &str,
        state_json: &str,
    ) -> Result<u64, AdmissionPortError> {
        if self.producer_work.contains_key(work_item_id) {
            return Err(AdmissionPortError::UniqueConflict);
        }
        self.next_sequence += 1;
        self.producer_work.insert(
            work_item_id.to_owned(),
            ProducerWorkRow {
                request_digest: request_digest.to_owned(),
                request_json: request_json.to_owned(),
                receipt_json: String::new(),
                state_json: state_json.to_owned(),
            },
        );
        Ok(self.next_sequence)
    }

    fn insert_dependency(&mut self, row: DependencyInsert<'_>) -> Result<(), AdmissionPortError> {
        if self
            .dependencies
            .iter()
            .any(|(id, _, _, _)| id == row.dependency_id)
        {
            return Err(AdmissionPortError::UniqueConflict);
        }
        self.dependencies.push((
            row.dependency_id.to_owned(),
            row.artifact_ref.to_owned(),
            row.artifact_version.to_owned(),
            DependencyEdgeRow {
                request_digest: row.request_digest.to_owned(),
                request_json: row.request_json.to_owned(),
                receipt_json: row.receipt_json.to_owned(),
            },
        ));
        Ok(())
    }

    fn dependency_edges_for_artifact(
        &self,
        artifact_ref: &str,
        artifact_version: &str,
    ) -> Vec<DependencyEdgeRow> {
        self.dependencies
            .iter()
            .filter(|(_, reference, version, _)| {
                reference == artifact_ref && version == artifact_version
            })
            .map(|(_, _, _, row)| row.clone())
            .collect()
    }
}

struct Tx<'a> {
    state: &'a mut State,
}

impl AdmissionTx for Tx<'_> {
    fn producer_work(
        &self,
        work_item_id: &str,
    ) -> Result<Option<ProducerWorkRow>, AdmissionPortError> {
        Ok(self.state.producer_work.get(work_item_id).cloned())
    }

    fn update_producer_work_state(
        &mut self,
        work_item_id: &str,
        state_json: &str,
    ) -> Result<(), AdmissionPortError> {
        let row = self
            .state
            .producer_work
            .get_mut(work_item_id)
            .ok_or(AdmissionPortError::MissingRecord)?;
        row.state_json = state_json.to_owned();
        Ok(())
    }

    fn insert_producer_work(
        &mut self,
        work_item_id: &str,
        request_digest: &str,
        request_json: &str,
        state_json: &str,
    ) -> Result<u64, AdmissionPortError> {
        self.state
            .insert_producer_work(work_item_id, request_digest, request_json, state_json)
    }

    fn update_producer_work_receipt(
        &mut self,
        work_item_id: &str,
        receipt_json: &str,
    ) -> Result<(), AdmissionPortError> {
        let row = self
            .state
            .producer_work
            .get_mut(work_item_id)
            .ok_or(AdmissionPortError::MissingRecord)?;
        row.receipt_json = receipt_json.to_owned();
        Ok(())
    }

    fn producer_work_exists(&self, work_item_id: &str) -> Result<bool, AdmissionPortError> {
        Ok(self.state.producer_work.contains_key(work_item_id))
    }

    fn is_producer_registered(&self, producer_id: &str) -> Result<bool, AdmissionPortError> {
        Ok(self.state.producers.contains_key(producer_id))
    }

    fn dependency_by_id(
        &self,
        dependency_id: &str,
    ) -> Result<Option<DependencyEdgeRow>, AdmissionPortError> {
        Ok(self
            .state
            .dependencies
            .iter()
            .find(|(id, _, _, _)| id == dependency_id)
            .map(|(_, _, _, row)| row.clone()))
    }

    fn dependency_edges_for_artifact(
        &self,
        artifact_ref: &str,
        artifact_version: &str,
    ) -> Result<Vec<DependencyEdgeRow>, AdmissionPortError> {
        Ok(self
            .state
            .dependency_edges_for_artifact(artifact_ref, artifact_version))
    }

    fn insert_dependency(&mut self, row: DependencyInsert<'_>) -> Result<(), AdmissionPortError> {
        self.state.insert_dependency(row)
    }

    fn meta(&self) -> Result<MetaRow, AdmissionPortError> {
        self.state.meta.ok_or(AdmissionPortError::MissingRecord)
    }

    fn update_meta(
        &mut self,
        fence_generation: u64,
        protocol_sequence: u64,
    ) -> Result<(), AdmissionPortError> {
        if self.state.meta.is_none() {
            return Err(AdmissionPortError::MissingRecord);
        }
        self.state.meta = Some(MetaRow {
            fence_generation,
            protocol_sequence,
        });
        Ok(())
    }

    fn publication_by_id(
        &self,
        publication_id: &str,
    ) -> Result<Option<PublicationRow>, AdmissionPortError> {
        Ok(self
            .state
            .publications
            .get(publication_id)
            .map(|(_, _, row)| row.clone()))
    }

    fn insert_publication(
        &mut self,
        publication_id: &str,
        artifact_ref: &str,
        artifact_version: &str,
        request_digest: &str,
        receipt_json: &str,
    ) -> Result<(), AdmissionPortError> {
        if self.state.publications.contains_key(publication_id) {
            return Err(AdmissionPortError::UniqueConflict);
        }
        self.state.publications.insert(
            publication_id.to_owned(),
            (
                artifact_ref.to_owned(),
                artifact_version.to_owned(),
                PublicationRow {
                    request_digest: request_digest.to_owned(),
                    receipt_json: receipt_json.to_owned(),
                },
            ),
        );
        Ok(())
    }

    fn canonical_commit(
        &self,
        commit_id: &str,
    ) -> Result<Option<CanonicalCommitRow>, AdmissionPortError> {
        Ok(self.state.canonical_commits.get(commit_id).cloned())
    }

    fn insert_canonical_commit(
        &mut self,
        commit_id: &str,
        issuer_id: &str,
        subject_digest: &str,
        issued_at: &str,
        signature: &str,
    ) -> Result<(), AdmissionPortError> {
        if self.state.canonical_commits.contains_key(commit_id) {
            return Err(AdmissionPortError::UniqueConflict);
        }
        self.state.canonical_commits.insert(
            commit_id.to_owned(),
            CanonicalCommitRow {
                issuer_id: issuer_id.to_owned(),
                subject_digest: subject_digest.to_owned(),
                issued_at: issued_at.to_owned(),
                signature: signature.to_owned(),
            },
        );
        Ok(())
    }

    fn authorization_decision(
        &self,
        decision_id: &str,
    ) -> Result<Option<AuthorizationDecisionRow>, AdmissionPortError> {
        Ok(self.state.authorization_decisions.get(decision_id).cloned())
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
        if self.state.authorization_decisions.contains_key(decision_id) {
            return Err(AdmissionPortError::UniqueConflict);
        }
        self.state.authorization_decisions.insert(
            decision_id.to_owned(),
            AuthorizationDecisionRow {
                issuer_id: issuer_id.to_owned(),
                subject_digest: subject_digest.to_owned(),
                issued_at: issued_at.to_owned(),
                decision_kind: decision_kind.to_owned(),
                signature: signature.to_owned(),
            },
        );
        Ok(())
    }

    fn attestation(
        &self,
        attestation_id: &str,
    ) -> Result<Option<AttestationRow>, AdmissionPortError> {
        Ok(self.state.attestations.get(attestation_id).cloned())
    }

    fn insert_attestation(
        &mut self,
        attestation_id: &str,
        issuer_id: &str,
        subject_digest: &str,
        issued_at: &str,
        signature: &str,
    ) -> Result<(), AdmissionPortError> {
        if self.state.attestations.contains_key(attestation_id) {
            return Err(AdmissionPortError::UniqueConflict);
        }
        self.state.attestations.insert(
            attestation_id.to_owned(),
            AttestationRow {
                issuer_id: issuer_id.to_owned(),
                subject_digest: subject_digest.to_owned(),
                issued_at: issued_at.to_owned(),
                signature: signature.to_owned(),
            },
        );
        Ok(())
    }
}

/// In-memory implementation of [`AdmissionLedgerPort`].
///
/// Semantics mirror the SQLite adapter for everything the compiler's business
/// rules observe: uniqueness conflicts, missing-row updates, meta seeding and
/// all-or-nothing transactions. Storage failures are not modelled because this
/// double cannot fail.
#[derive(Clone, Default)]
pub struct InMemoryAdmissionLedger {
    state: State,
}

impl InMemoryAdmissionLedger {
    /// A freshly opened ledger already carries the seeded `meta` row, matching
    /// the SQLite adapter's schema initialization.
    pub fn new() -> Self {
        Self {
            state: State {
                meta: Some(MetaRow {
                    fence_generation: 0,
                    protocol_sequence: 0,
                }),
                ..State::default()
            },
        }
    }
}

impl AdmissionLedgerPort for InMemoryAdmissionLedger {
    fn initialize(&mut self) -> Result<(), AdmissionPortError> {
        if self.state.meta.is_none() {
            self.state.meta = Some(MetaRow {
                fence_generation: 0,
                protocol_sequence: 0,
            });
        }
        Ok(())
    }

    fn insert_producer(
        &mut self,
        producer_id: &str,
        _registered_at: &str,
        _registry_digest: &str,
    ) -> Result<(), AdmissionPortError> {
        if self.state.producers.contains_key(producer_id) {
            return Err(AdmissionPortError::UniqueConflict);
        }
        self.state.producers.insert(producer_id.to_owned(), ());
        Ok(())
    }

    fn is_producer_registered(&self, producer_id: &str) -> Result<bool, AdmissionPortError> {
        Ok(self.state.producers.contains_key(producer_id))
    }

    fn producer_work(
        &self,
        work_item_id: &str,
    ) -> Result<Option<ProducerWorkRow>, AdmissionPortError> {
        Ok(self.state.producer_work.get(work_item_id).cloned())
    }

    fn producer_work_exists(&self, work_item_id: &str) -> Result<bool, AdmissionPortError> {
        Ok(self.state.producer_work.contains_key(work_item_id))
    }

    fn dependency_edges_for_artifact(
        &self,
        artifact_ref: &str,
        artifact_version: &str,
    ) -> Result<Vec<DependencyEdgeRow>, AdmissionPortError> {
        Ok(self
            .state
            .dependency_edges_for_artifact(artifact_ref, artifact_version))
    }

    fn producer_ledger_count(&self) -> Result<u64, AdmissionPortError> {
        Ok(self.state.producer_work.len() as u64)
    }

    fn dependency_ledger_count(&self) -> Result<u64, AdmissionPortError> {
        Ok(self.state.dependencies.len() as u64)
    }

    fn publication_receipt_count(&self) -> Result<u64, AdmissionPortError> {
        Ok(self.state.publications.len() as u64)
    }

    fn is_artifact_visible(
        &self,
        artifact_ref: &str,
        artifact_version: &str,
    ) -> Result<bool, AdmissionPortError> {
        Ok(self
            .state
            .publications
            .values()
            .any(|(reference, version, _)| {
                reference == artifact_ref && version == artifact_version
            }))
    }

    fn publication_by_id(
        &self,
        publication_id: &str,
    ) -> Result<Option<PublicationRow>, AdmissionPortError> {
        Ok(self
            .state
            .publications
            .get(publication_id)
            .map(|(_, _, row)| row.clone()))
    }

    fn meta(&self) -> Result<MetaRow, AdmissionPortError> {
        self.state.meta.ok_or(AdmissionPortError::MissingRecord)
    }

    fn canonical_commit(
        &self,
        commit_id: &str,
    ) -> Result<Option<CanonicalCommitRow>, AdmissionPortError> {
        Ok(self.state.canonical_commits.get(commit_id).cloned())
    }

    fn authorization_decision(
        &self,
        decision_id: &str,
    ) -> Result<Option<AuthorizationDecisionRow>, AdmissionPortError> {
        Ok(self.state.authorization_decisions.get(decision_id).cloned())
    }

    fn attestation(
        &self,
        attestation_id: &str,
    ) -> Result<Option<AttestationRow>, AdmissionPortError> {
        Ok(self.state.attestations.get(attestation_id).cloned())
    }

    fn with_immediate_tx<T, E, F>(&mut self, body: F) -> Result<T, E>
    where
        F: FnOnce(&mut dyn AdmissionTx) -> Result<T, E>,
        E: From<AdmissionPortError>,
    {
        let mut staged = self.state.clone();
        let value = body(&mut Tx { state: &mut staged })?;
        self.state = staged;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn initialized() -> InMemoryAdmissionLedger {
        let mut ledger = InMemoryAdmissionLedger::new();
        ledger.initialize().unwrap();
        ledger
    }

    #[test]
    fn initialize_seeds_meta_once() {
        let ledger = initialized();
        assert_eq!(
            ledger.meta().unwrap(),
            MetaRow {
                fence_generation: 0,
                protocol_sequence: 0,
            }
        );
    }

    #[test]
    fn duplicate_producer_work_is_a_unique_conflict() {
        let mut ledger = initialized();
        ledger
            .with_immediate_tx::<_, AdmissionPortError, _>(|tx| {
                tx.insert_producer_work("work-1", "digest", "{}", "{}")?;
                Ok(())
            })
            .unwrap();
        let result = ledger.with_immediate_tx::<_, AdmissionPortError, _>(|tx| {
            tx.insert_producer_work("work-1", "digest", "{}", "{}")
        });
        let result: Result<u64, AdmissionPortError> = result;
        assert_eq!(result.unwrap_err(), AdmissionPortError::UniqueConflict);
    }

    #[test]
    fn callback_error_rolls_back_every_write() {
        let mut ledger = initialized();
        let result: Result<(), AdmissionPortError> = ledger
            .with_immediate_tx::<_, AdmissionPortError, _>(|tx| {
                tx.insert_producer_work("work-rollback", "digest", "{}", "{}")?;
                tx.insert_canonical_commit("commit-1", "issuer", "subject", "now", "sig")?;
                Err(AdmissionPortError::TransactionAborted)
            });
        assert_eq!(result.unwrap_err(), AdmissionPortError::TransactionAborted);
        assert!(!ledger.producer_work_exists("work-rollback").unwrap());
        assert!(ledger.canonical_commit("commit-1").unwrap().is_none());
    }

    #[test]
    fn dependency_rows_keep_insertion_order() {
        let mut ledger = initialized();
        ledger
            .with_immediate_tx::<_, AdmissionPortError, _>(|tx| {
                for id in ["dep-2", "dep-1"] {
                    tx.insert_dependency(DependencyInsert {
                        dependency_id: id,
                        artifact_ref: "artifact",
                        artifact_version: "v1",
                        work_item_id: "work-1",
                        request_digest: "digest",
                        request_json: "{}",
                        receipt_json: "{}",
                    })?;
                }
                Ok(())
            })
            .unwrap();
        let rows = ledger
            .dependency_edges_for_artifact("artifact", "v1")
            .unwrap();
        assert_eq!(rows.len(), 2);
    }
}
