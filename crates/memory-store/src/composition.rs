//! Composition facade for canonical memory storage and durable event acceptance.

use crate::MemoryRevision;
use memory_domain::{MemoryVersion, OpaqueId, ScopeRef};
use memory_event_store::{AcceptedReceipt, EventEnvelope, EventStore, EventStoreError};
use memory_storage::{CommitReceipt, CommitSequence, MemoryStorage, PrepareRequest, StorageError};
use std::fmt;

/// A canonical memory revision and its corresponding event acceptance request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposedCommit {
    pub memory_id: OpaqueId,
    pub expected_current_version: Option<OpaqueId>,
    pub revision: MemoryRevision,
    pub publication_id: String,
    pub generation: u64,
    pub idempotency_key: String,
    pub request_digest: String,
    pub envelope: EventEnvelope,
}

/// The result of publishing a revision and accepting its event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposedReceipt {
    pub memory_id: OpaqueId,
    pub version_id: OpaqueId,
    pub commit_sequence: CommitSequence,
    pub event: AcceptedReceipt,
    pub idempotency_key: String,
}

/// A visible canonical revision and its events at the same commit sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposedView {
    pub version: MemoryVersion,
    pub commit_sequence: CommitSequence,
    pub events: Vec<AcceptedReceipt>,
}

/// Errors produced by the storage and event-store composition boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompositionError {
    InvalidDomain(memory_domain::DomainError),
    Storage(StorageError),
    Event(EventStoreError),
    MemoryIdentityMismatch,
    IdempotencyKeyMismatch,
    MissingCommitSequence,
    OrphanedEventLink,
}

impl From<StorageError> for CompositionError {
    fn from(value: StorageError) -> Self {
        Self::Storage(value)
    }
}

impl From<EventStoreError> for CompositionError {
    fn from(value: EventStoreError) -> Self {
        Self::Event(value)
    }
}

impl fmt::Display for CompositionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomain(error) => write!(formatter, "invalid domain: {error:?}"),
            Self::Storage(error) => write!(formatter, "storage error: {error:?}"),
            Self::Event(error) => write!(formatter, "event store error: {error:?}"),
            Self::MemoryIdentityMismatch => {
                formatter.write_str("memory identity does not match revision")
            }
            Self::IdempotencyKeyMismatch => {
                formatter.write_str("event and storage idempotency keys differ")
            }
            Self::MissingCommitSequence => {
                formatter.write_str("visible revision has no commit sequence")
            }
            Self::OrphanedEventLink => {
                formatter.write_str("indexed event missing from event store")
            }
        }
    }
}

/// Coordinates hidden storage preparation, event acceptance and publication.
///
/// The in-memory index associates accepted events with published storage
/// sequences. It is deliberately not the authority for canonical visibility.
pub struct ComposedMemoryStore<S: MemoryStorage, E: EventStore> {
    storage: S,
    events: E,
    event_index: Vec<(OpaqueId, CommitSequence, AcceptedReceipt)>,
}

impl<S: MemoryStorage, E: EventStore> ComposedMemoryStore<S, E> {
    pub fn new(storage: S, events: E) -> Self {
        Self {
            storage,
            events,
            event_index: Vec::new(),
        }
    }

    pub fn into_parts(self) -> (S, E) {
        (self.storage, self.events)
    }

    /// Prepares a hidden revision, accepts its event, and publishes the revision.
    ///
    /// Replaying the same key and digest reuses both durable receipts.
    pub fn commit(
        &mut self,
        commit: ComposedCommit,
        scope: &[ScopeRef],
    ) -> Result<ComposedReceipt, CompositionError> {
        validate_scope(scope)?;
        commit
            .revision
            .validate()
            .map_err(CompositionError::InvalidDomain)?;

        if commit.memory_id != commit.revision.memory_id {
            return Err(CompositionError::MemoryIdentityMismatch);
        }

        if commit.idempotency_key.is_empty() {
            return Err(CompositionError::InvalidDomain(
                memory_domain::DomainError::EmptyRequiredField("idempotency_key"),
            ));
        }

        if commit.envelope.idempotency_key != commit.idempotency_key {
            return Err(CompositionError::IdempotencyKeyMismatch);
        }

        if let Some(receipt) = self.storage.resolve_idempotency(
            &commit.idempotency_key,
            &commit.request_digest,
            scope,
        )? {
            let event = self.events.accept(commit.envelope, scope)?;
            return Ok(self.make_receipt(receipt, event));
        }

        let ComposedCommit {
            memory_id,
            expected_current_version,
            revision,
            publication_id,
            generation,
            idempotency_key,
            request_digest,
            envelope,
        } = commit;

        let _prepared = self.storage.prepare_version(
            PrepareRequest {
                memory_id,
                expected_current_version: expected_current_version.clone(),
                new_version: revision,
                idempotency_key: idempotency_key.clone(),
                request_digest,
                publication_id: publication_id.clone(),
                generation,
            },
            scope,
        )?;

        let event = self.events.accept(envelope, scope)?;

        let receipt =
            self.storage
                .publish_prepared(&publication_id, expected_current_version, scope)?;

        Ok(self.make_receipt(receipt, event))
    }

    /// Reads the current revision and only the accepted events associated with
    /// its canonical storage commit sequence.
    pub fn read_composed(
        &self,
        memory_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<ComposedView>, CompositionError> {
        validate_scope(scope)?;

        let Some(version) = self.storage.read_current(memory_id, scope)? else {
            return Ok(None);
        };

        const PAGE_SIZE: usize = 256;
        let mut cursor = None;
        let mut found_sequence = None;
        loop {
            let page = self.storage.list_changes(cursor, scope, PAGE_SIZE)?;
            if let Some(record) = page
                .records
                .iter()
                .find(|record| record.version_id == version.memory_version_id)
            {
                found_sequence = Some(record.commit_sequence);
                break;
            }
            if page.records.len() < PAGE_SIZE || page.next_cursor == cursor {
                break;
            }
            cursor = page.next_cursor;
        }
        let commit_sequence = found_sequence.ok_or(CompositionError::MissingCommitSequence)?;

        let mut visible_events = Vec::new();

        for (indexed_memory_id, indexed_sequence, event) in &self.event_index {
            if indexed_memory_id != memory_id || *indexed_sequence != commit_sequence {
                continue;
            }

            match self.events.status(&event.event_id, scope)? {
                Some(receipt) => visible_events.push(receipt),
                None => return Err(CompositionError::OrphanedEventLink),
            }
        }

        Ok(Some(ComposedView {
            version,
            commit_sequence,
            events: visible_events,
        }))
    }

    fn make_receipt(&mut self, receipt: CommitReceipt, event: AcceptedReceipt) -> ComposedReceipt {
        let memory_id = receipt.memory_id;
        let version_id = receipt.resulting_version_id;
        let commit_sequence = receipt.commit_sequence;
        let idempotency_key = receipt.idempotency_key;

        if !self
            .event_index
            .iter()
            .any(|(indexed_memory_id, indexed_sequence, indexed_event)| {
                indexed_memory_id == &memory_id
                    && *indexed_sequence == commit_sequence
                    && indexed_event.event_id == event.event_id
            })
        {
            self.event_index
                .push((memory_id.clone(), commit_sequence, event.clone()));
        }

        ComposedReceipt {
            memory_id,
            version_id,
            commit_sequence,
            event,
            idempotency_key,
        }
    }
}

fn validate_scope(scope: &[ScopeRef]) -> Result<(), CompositionError> {
    if scope.is_empty() {
        return Err(CompositionError::InvalidDomain(
            memory_domain::DomainError::EmptyRequiredField("scope"),
        ));
    }

    scope
        .iter()
        .try_for_each(ScopeRef::validate)
        .map_err(CompositionError::InvalidDomain)
}
