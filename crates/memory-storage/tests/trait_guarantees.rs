use std::collections::{HashMap, HashSet};

use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeRef};
use memory_storage::{
    ChangePage, ChangeRecord, CommitReceipt, CommitRequest, CommitSequence, MemoryStorage,
    PrepareRequest, PreparedCommitReceipt, PublicationState, StorageError,
};

#[derive(Clone)]
struct PreparedEntry {
    request: PrepareRequest,
    scope: Vec<ScopeRef>,
}

struct InMemoryStorage {
    memories: HashMap<String, Memory>,
    versions: HashMap<String, MemoryVersion>,
    current: HashMap<String, OpaqueId>,
    log: Vec<ChangeRecord>,
    idempotency: HashMap<String, (String, CommitReceipt)>,
    next_sequence: u64,
    forgotten: HashSet<String>,
    forgotten_versions: HashSet<String>,
    forget_fences: HashMap<String, i64>,
    version_forget_fences: HashMap<String, i64>,
    prepared: HashMap<String, PreparedEntry>,
    publication_states: HashMap<String, PublicationState>,
}

impl Default for InMemoryStorage {
    fn default() -> Self {
        Self {
            memories: HashMap::new(),
            versions: HashMap::new(),
            current: HashMap::new(),
            log: Vec::new(),
            idempotency: HashMap::new(),
            next_sequence: 1,
            forgotten: HashSet::new(),
            forgotten_versions: HashSet::new(),
            forget_fences: HashMap::new(),
            version_forget_fences: HashMap::new(),
            prepared: HashMap::new(),
            publication_states: HashMap::new(),
        }
    }
}

impl InMemoryStorage {
    fn visible(memory: &Memory, scope: &[ScopeRef]) -> bool {
        memory.scope_refs.iter().any(|stored| {
            scope
                .iter()
                .any(|requested| stored.scope_id == requested.scope_id)
        })
    }

    fn version_key(memory_id: &OpaqueId, version_id: &OpaqueId) -> String {
        format!("{}:{}", memory_id.as_str(), version_id.as_str())
    }

    fn snapshot_log(&self) -> Vec<(u64, String, String)> {
        self.log
            .iter()
            .map(|record| {
                (
                    record.commit_sequence.0,
                    record.memory_id.as_str().to_owned(),
                    record.version_id.as_str().to_owned(),
                )
            })
            .collect()
    }

    fn snapshot_memories(&self) -> Vec<Memory> {
        self.memories.values().cloned().collect()
    }

    fn snapshot_versions(&self) -> Vec<MemoryVersion> {
        self.versions.values().cloned().collect()
    }

    fn restore_from_log(
        records: &[(u64, String, String)],
        memories: &[Memory],
        versions: &[MemoryVersion],
    ) -> Result<Self, StorageError> {
        let mut storage = Self::default();

        for memory in memories {
            let key = memory.memory_id.as_str().to_owned();

            if storage.memories.insert(key, memory.clone()).is_some() {
                return Err(StorageError::InvalidSchema);
            }

            if let Some(current) = &memory.current_version_id {
                storage
                    .current
                    .insert(memory.memory_id.as_str().to_owned(), current.clone());
            }
        }

        for version in versions {
            let key = version.memory_version_id.as_str().to_owned();

            if storage.versions.insert(key, version.clone()).is_some() {
                return Err(StorageError::InvalidSchema);
            }

            if !storage.memories.contains_key(version.memory_id.as_str()) {
                return Err(StorageError::InvalidSchema);
            }
        }

        for (index, (sequence, memory_id, version_id)) in records.iter().enumerate() {
            let expected = u64::try_from(index)
                .ok()
                .and_then(|value| value.checked_add(1))
                .ok_or(StorageError::InvalidSchema)?;

            if *sequence != expected {
                return Err(StorageError::InvalidSchema);
            }

            let memory_id = OpaqueId::new(memory_id).map_err(|_| StorageError::InvalidSchema)?;
            let version_id = OpaqueId::new(version_id).map_err(|_| StorageError::InvalidSchema)?;

            let memory = storage
                .memories
                .get(memory_id.as_str())
                .ok_or(StorageError::InvalidSchema)?;

            let version = storage
                .versions
                .get(version_id.as_str())
                .ok_or(StorageError::InvalidSchema)?;

            if version.memory_id != memory_id || memory.memory_id != memory_id {
                return Err(StorageError::InvalidSchema);
            }

            storage
                .current
                .insert(memory_id.as_str().to_owned(), version_id.clone());

            storage.log.push(ChangeRecord {
                commit_sequence: CommitSequence(*sequence),
                memory_id,
                version_id,
            });
        }

        storage.next_sequence = match storage.log.last() {
            Some(record) => record
                .commit_sequence
                .0
                .checked_add(1)
                .ok_or(StorageError::InvalidSchema)?,
            None => 1,
        };

        Ok(storage)
    }

    fn commit_inner(
        &mut self,
        request: CommitRequest,
        scope: &[ScopeRef],
    ) -> Result<CommitReceipt, StorageError> {
        if let Some((digest, receipt)) = self.idempotency.get(&request.idempotency_key) {
            return if digest == &request.request_digest {
                Ok(receipt.clone())
            } else {
                Err(StorageError::IdempotencyConflict)
            };
        }

        let memory_key = request.memory_id.as_str();

        let memory = self
            .memories
            .get(memory_key)
            .ok_or(StorageError::NotFoundOrNotVisible)?;

        if !Self::visible(memory, scope) {
            return Err(StorageError::NotFoundOrNotVisible);
        }

        if self.forgotten.contains(memory_key) {
            return Err(StorageError::NotFoundOrNotVisible);
        }

        if request.new_version.memory_id != request.memory_id {
            return Err(StorageError::InvalidReference);
        }

        let actual_current = self.current.get(memory_key);

        if actual_current != request.expected_current_version.as_ref() {
            return Err(StorageError::StaleVersion);
        }

        let version_key = request.new_version.memory_version_id.as_str();

        if let Some(existing) = self.versions.get(version_key) {
            if existing != &request.new_version {
                return Err(StorageError::VersionImmutable);
            }
        }

        let sequence = self.next_sequence;
        let next_sequence = sequence.checked_add(1).ok_or(StorageError::InvalidSchema)?;

        let receipt = CommitReceipt {
            memory_id: request.memory_id.clone(),
            resulting_version_id: request.new_version.memory_version_id.clone(),
            commit_sequence: CommitSequence(sequence),
            idempotency_key: request.idempotency_key.clone(),
        };

        let record = ChangeRecord {
            commit_sequence: CommitSequence(sequence),
            memory_id: request.memory_id.clone(),
            version_id: request.new_version.memory_version_id.clone(),
        };

        self.versions
            .entry(version_key.to_owned())
            .or_insert(request.new_version.clone());

        self.current.insert(
            memory_key.to_owned(),
            request.new_version.memory_version_id.clone(),
        );

        self.log.push(record);

        self.idempotency.insert(
            request.idempotency_key,
            (request.request_digest, receipt.clone()),
        );

        self.next_sequence = next_sequence;

        Ok(receipt)
    }

    fn fixture() -> Self {
        let mut storage = Self::default();
        let scope = test_scope();

        storage
            .create_memory(test_memory("memory-1", &scope), &scope)
            .expect("create memory");

        storage
            .create_memory(test_memory("memory-2", &scope), &scope)
            .expect("create memory");

        storage
    }
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid opaque id")
}

fn test_scope() -> Vec<ScopeRef> {
    use memory_domain::ScopeKind;

    vec![ScopeRef {
        scope_id: id("scope-1"),
        scope_kind: ScopeKind::User,
        namespace_key: "namespace-1".to_owned(),
    }]
}

fn test_memory(memory_id: &str, scope: &[ScopeRef]) -> Memory {
    Memory {
        memory_id: id(memory_id),
        memory_kind: "fact".to_owned(),
        scope_refs: scope.to_vec(),
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Candidate,
        retention_class: "standard".to_owned(),
        sensitivity: "normal".to_owned(),
        created_at: "now".to_owned(),
        updated_at: "now".to_owned(),
    }
}

fn test_version(
    memory_id: &str,
    version_id: &str,
    number: u64,
    parent: Option<&str>,
    digest: &str,
) -> MemoryVersion {
    MemoryVersion {
        memory_version_id: id(version_id),
        memory_id: id(memory_id),
        version_number: number,
        parent_version_id: parent.map(id),
        created_at: "now".to_owned(),
        author_kind: "test".to_owned(),
        change_reason: "test".to_owned(),
        claims: Vec::new(),
        entity_refs: Vec::new(),
        relation_refs: Vec::new(),
        source_refs: Vec::new(),
        provenance_refs: Vec::new(),
        content_digest: digest.to_owned(),
        schema_version: "1".to_owned(),
    }
}

fn request(
    memory_id: &str,
    version_id: &str,
    number: u64,
    parent: Option<&str>,
    digest: &str,
    key: &str,
    request_digest: &str,
) -> CommitRequest {
    CommitRequest {
        memory_id: id(memory_id),
        expected_current_version: parent.map(id),
        new_version: test_version(memory_id, version_id, number, parent, digest),
        idempotency_key: key.to_owned(),
        request_digest: request_digest.to_owned(),
    }
}

impl MemoryStorage for InMemoryStorage {
    fn create_memory(&mut self, memory: Memory, _scope: &[ScopeRef]) -> Result<(), StorageError> {
        let key = memory.memory_id.as_str().to_owned();

        if self.memories.contains_key(&key) {
            return Err(StorageError::InvalidReference);
        }

        if let Some(current) = &memory.current_version_id {
            self.current.insert(key.clone(), current.clone());
        }

        self.memories.insert(key, memory);
        Ok(())
    }

    fn read_current(
        &self,
        memory_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<MemoryVersion>, StorageError> {
        let key = memory_id.as_str();

        let Some(memory) = self.memories.get(key) else {
            return Ok(None);
        };

        if !Self::visible(memory, scope) || self.forgotten.contains(key) {
            return Ok(None);
        }

        let Some(version_id) = self.current.get(key) else {
            return Ok(None);
        };

        if self
            .forgotten_versions
            .contains(&Self::version_key(memory_id, version_id))
        {
            return Ok(None);
        }

        Ok(self.versions.get(version_id.as_str()).cloned())
    }

    fn read_memory(
        &self,
        memory_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<Memory>, StorageError> {
        let key = memory_id.as_str();

        let Some(memory) = self.memories.get(key) else {
            return Ok(None);
        };

        if !Self::visible(memory, scope) || self.forgotten.contains(key) {
            return Ok(None);
        }

        Ok(Some(memory.clone()))
    }

    fn read_version(
        &self,
        memory_id: &OpaqueId,
        version_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<MemoryVersion>, StorageError> {
        let key = memory_id.as_str();

        let Some(memory) = self.memories.get(key) else {
            return Ok(None);
        };

        if !Self::visible(memory, scope) || self.forgotten.contains(key) {
            return Ok(None);
        }

        if self
            .forgotten_versions
            .contains(&Self::version_key(memory_id, version_id))
        {
            return Ok(None);
        }

        Ok(self
            .versions
            .get(version_id.as_str())
            .filter(|version| version.memory_id == *memory_id)
            .cloned())
    }

    fn commit_version(
        &mut self,
        request: CommitRequest,
        scope: &[ScopeRef],
    ) -> Result<CommitReceipt, StorageError> {
        self.commit_inner(request, scope)
    }

    /// This in-memory double models storage guarantees, not trust semantics:
    /// the declaration is accepted and discarded, and no read projects it.
    /// Trust behaviour is owned by the SQLite adapter's contract tests.
    fn commit_version_with_trust(
        &mut self,
        request: CommitRequest,
        _trust: memory_domain::ContentTrustState,
        scope: &[ScopeRef],
    ) -> Result<CommitReceipt, StorageError> {
        self.commit_inner(request, scope)
    }

    fn read_content_trust(
        &self,
        _memory_id: &OpaqueId,
        _version_id: &OpaqueId,
        _scope: &[ScopeRef],
    ) -> Result<Option<memory_domain::ContentTrustState>, StorageError> {
        Ok(None)
    }

    fn prepare_version(
        &mut self,
        request: PrepareRequest,
        scope: &[ScopeRef],
    ) -> Result<PreparedCommitReceipt, StorageError> {
        if let Some(existing) = self.prepared.get(&request.publication_id) {
            if existing.request == request {
                return Ok(PreparedCommitReceipt {
                    memory_id: request.memory_id,
                    prepared_version_id: request.new_version.memory_version_id,
                    publication_id: request.publication_id,
                    generation: request.generation,
                    idempotency_key: request.idempotency_key,
                });
            }

            return Err(StorageError::PublicationStateConflict);
        }

        if let Some((digest, _)) = self.idempotency.get(&request.idempotency_key) {
            if digest != &request.request_digest {
                return Err(StorageError::IdempotencyConflict);
            }
            return Err(StorageError::PublicationStateConflict);
        }

        let memory = self
            .memories
            .get(request.memory_id.as_str())
            .ok_or(StorageError::NotFoundOrNotVisible)?;

        if !Self::visible(memory, scope) || self.forgotten.contains(request.memory_id.as_str()) {
            return Err(StorageError::NotFoundOrNotVisible);
        }

        if request.new_version.memory_id != request.memory_id {
            return Err(StorageError::InvalidReference);
        }

        if self.current.get(request.memory_id.as_str()) != request.expected_current_version.as_ref()
        {
            return Err(StorageError::StaleVersion);
        }

        if let Some(existing) = self
            .versions
            .get(request.new_version.memory_version_id.as_str())
        {
            if existing != &request.new_version {
                return Err(StorageError::VersionImmutable);
            }
        }

        let receipt = PreparedCommitReceipt {
            memory_id: request.memory_id.clone(),
            prepared_version_id: request.new_version.memory_version_id.clone(),
            publication_id: request.publication_id.clone(),
            generation: request.generation,
            idempotency_key: request.idempotency_key.clone(),
        };

        self.prepared.insert(
            request.publication_id.clone(),
            PreparedEntry {
                request,
                scope: scope.to_vec(),
            },
        );

        self.publication_states.insert(
            receipt.publication_id.clone(),
            PublicationState::PreparedHidden,
        );

        Ok(receipt)
    }

    /// Same boundary as `commit_version_with_trust`: accepted and discarded.
    fn prepare_version_with_trust(
        &mut self,
        request: PrepareRequest,
        _trust: memory_domain::ContentTrustState,
        scope: &[ScopeRef],
    ) -> Result<PreparedCommitReceipt, StorageError> {
        self.prepare_version(request, scope)
    }

    fn publish_prepared(
        &mut self,
        publication_id: &str,
        expected_current_version: Option<OpaqueId>,
        scope: &[ScopeRef],
    ) -> Result<CommitReceipt, StorageError> {
        let prepared = self
            .prepared
            .get(publication_id)
            .cloned()
            .ok_or(StorageError::NotFoundOrNotVisible)?;

        let memory = self
            .memories
            .get(prepared.request.memory_id.as_str())
            .ok_or(StorageError::NotFoundOrNotVisible)?;

        if !Self::visible(memory, scope)
            || !Self::visible(memory, &prepared.scope)
            || self.forgotten.contains(prepared.request.memory_id.as_str())
        {
            return Err(StorageError::NotFoundOrNotVisible);
        }

        if self.publication_states.get(publication_id) == Some(&PublicationState::Published) {
            return self
                .idempotency
                .get(&prepared.request.idempotency_key)
                .map(|(_, receipt)| receipt.clone())
                .ok_or(StorageError::PublicationStateConflict);
        }

        let request = CommitRequest {
            memory_id: prepared.request.memory_id,
            expected_current_version,
            new_version: prepared.request.new_version,
            idempotency_key: prepared.request.idempotency_key,
            request_digest: prepared.request.request_digest,
        };

        let receipt = self.commit_inner(request, scope)?;

        self.publication_states
            .insert(publication_id.to_owned(), PublicationState::Published);

        Ok(receipt)
    }

    fn publication_state(
        &self,
        publication_id: &str,
        scope: &[ScopeRef],
    ) -> Result<Option<PublicationState>, StorageError> {
        let Some(prepared) = self.prepared.get(publication_id) else {
            return Ok(None);
        };

        let Some(memory) = self.memories.get(prepared.request.memory_id.as_str()) else {
            return Ok(None);
        };

        if !Self::visible(memory, scope)
            || self.forgotten.contains(prepared.request.memory_id.as_str())
        {
            return Ok(None);
        }

        Ok(self.publication_states.get(publication_id).copied())
    }

    fn forget_memory(
        &mut self,
        memory_id: &OpaqueId,
        _reason_digest: &str,
        scope: &[ScopeRef],
    ) -> Result<i64, StorageError> {
        let key = memory_id.as_str().to_owned();

        if let Some(fence) = self.forget_fences.get(&key) {
            return Ok(*fence);
        }

        let memory = self
            .memories
            .get(&key)
            .ok_or(StorageError::NotFoundOrNotVisible)?;

        if !Self::visible(memory, scope) {
            return Err(StorageError::NotFoundOrNotVisible);
        }

        let fence = i64::try_from(self.next_sequence.saturating_sub(1))
            .map_err(|_| StorageError::InvalidReference)?;

        self.forgotten.insert(key.clone());

        if let Some(memory) = self.memories.get_mut(&key) {
            memory.lifecycle_state = MemoryLifecycle::Forgotten;
        }

        self.forget_fences.insert(key, fence);

        Ok(fence)
    }

    fn forget_version(
        &mut self,
        memory_id: &OpaqueId,
        version_id: &OpaqueId,
        _reason_digest: &str,
        scope: &[ScopeRef],
    ) -> Result<i64, StorageError> {
        let key = Self::version_key(memory_id, version_id);

        if let Some(fence) = self.version_forget_fences.get(&key) {
            return Ok(*fence);
        }

        let memory = self
            .memories
            .get(memory_id.as_str())
            .ok_or(StorageError::NotFoundOrNotVisible)?;

        if !Self::visible(memory, scope) || self.forgotten.contains(memory_id.as_str()) {
            return Err(StorageError::NotFoundOrNotVisible);
        }

        if !self
            .versions
            .get(version_id.as_str())
            .is_some_and(|version| version.memory_id == *memory_id)
        {
            return Err(StorageError::NotFoundOrNotVisible);
        }

        let fence = i64::try_from(self.next_sequence.saturating_sub(1))
            .map_err(|_| StorageError::InvalidReference)?;

        self.forgotten_versions.insert(key.clone());
        self.version_forget_fences.insert(key, fence);

        Ok(fence)
    }

    fn list_changes(
        &self,
        after: Option<CommitSequence>,
        scope: &[ScopeRef],
        limit: usize,
    ) -> Result<ChangePage, StorageError> {
        let mut records = Vec::new();

        for record in &self.log {
            if after.is_some_and(|cursor| record.commit_sequence <= cursor) {
                continue;
            }

            let Some(memory) = self.memories.get(record.memory_id.as_str()) else {
                continue;
            };

            if self.forgotten.contains(record.memory_id.as_str()) || !Self::visible(memory, scope) {
                continue;
            }

            if self
                .forgotten_versions
                .contains(&Self::version_key(&record.memory_id, &record.version_id))
            {
                continue;
            }

            if records.len() == limit {
                break;
            }

            records.push(record.clone());
        }

        let next_cursor = records.last().map(|record| record.commit_sequence);

        Ok(ChangePage {
            records,
            next_cursor,
        })
    }

    fn resolve_idempotency(
        &self,
        idempotency_key: &str,
        request_digest: &str,
        scope: &[ScopeRef],
    ) -> Result<Option<CommitReceipt>, StorageError> {
        let Some((digest, receipt)) = self.idempotency.get(idempotency_key) else {
            return Ok(None);
        };

        if digest != request_digest {
            return Err(StorageError::IdempotencyConflict);
        }

        let Some(memory) = self.memories.get(receipt.memory_id.as_str()) else {
            return Ok(None);
        };

        if self.forgotten.contains(receipt.memory_id.as_str()) || !Self::visible(memory, scope) {
            return Ok(None);
        }

        Ok(Some(receipt.clone()))
    }
}

#[test]
fn sequences_are_global_monotonic_and_contiguous() {
    let mut storage = InMemoryStorage::fixture();
    let scope = test_scope();

    let first = storage
        .commit_version(
            request("memory-1", "v1", 1, None, "a", "key-1", "digest-1"),
            &scope,
        )
        .expect("first commit");

    let second = storage
        .commit_version(
            request("memory-2", "v2", 1, None, "b", "key-2", "digest-2"),
            &scope,
        )
        .expect("second commit");

    let third = storage
        .commit_version(
            request("memory-1", "v3", 2, Some("v1"), "c", "key-3", "digest-3"),
            &scope,
        )
        .expect("third commit");

    assert_eq!(first.commit_sequence, CommitSequence(1));
    assert_eq!(second.commit_sequence, CommitSequence(2));
    assert_eq!(third.commit_sequence, CommitSequence(3));

    assert_eq!(
        storage.snapshot_log(),
        vec![
            (1, "memory-1".to_owned(), "v1".to_owned()),
            (2, "memory-2".to_owned(), "v2".to_owned()),
            (3, "memory-1".to_owned(), "v3".to_owned()),
        ]
    );
}

#[test]
fn version_identifier_is_immutable() {
    let mut storage = InMemoryStorage::fixture();
    let scope = test_scope();

    storage
        .commit_version(
            request("memory-1", "v1", 1, None, "original", "key-1", "digest-1"),
            &scope,
        )
        .expect("initial commit");

    let error = storage
        .commit_version(
            request(
                "memory-1",
                "v1",
                2,
                Some("v1"),
                "modified",
                "key-2",
                "digest-2",
            ),
            &scope,
        )
        .expect_err("changed version must fail");

    assert_eq!(error, StorageError::VersionImmutable);

    let original = storage
        .read_version(&id("memory-1"), &id("v1"), &scope)
        .expect("read version")
        .expect("version exists");

    assert_eq!(original.content_digest, "original");
    assert_eq!(storage.snapshot_log().len(), 1);
}

#[test]
fn competing_cas_commits_allow_exactly_one_winner() {
    let mut storage = InMemoryStorage::fixture();
    let scope = test_scope();

    storage
        .commit_version(
            request("memory-1", "v1", 1, None, "a", "key-1", "digest-1"),
            &scope,
        )
        .expect("initial commit");

    let first = storage.commit_version(
        request("memory-1", "v2", 2, Some("v1"), "b", "key-2", "digest-2"),
        &scope,
    );

    let second = storage.commit_version(
        request("memory-1", "v3", 2, Some("v1"), "c", "key-3", "digest-3"),
        &scope,
    );

    assert!(first.is_ok());
    assert_eq!(second, Err(StorageError::StaleVersion));
    assert_eq!(storage.snapshot_log().len(), 2);
}

#[test]
fn stale_cas_has_zero_side_effects() {
    let mut storage = InMemoryStorage::fixture();
    let scope = test_scope();

    storage
        .commit_version(
            request("memory-1", "v1", 1, None, "a", "key-1", "digest-1"),
            &scope,
        )
        .expect("initial commit");

    let error = storage
        .commit_version(
            request(
                "memory-1",
                "failed-version",
                2,
                Some("wrong-version"),
                "b",
                "failed-key",
                "failed-digest",
            ),
            &scope,
        )
        .expect_err("stale commit must fail");

    assert_eq!(error, StorageError::StaleVersion);

    assert_eq!(
        storage.read_version(&id("memory-1"), &id("failed-version"), &scope),
        Ok(None)
    );

    assert_eq!(storage.current.get("memory-1"), Some(&id("v1")));

    assert_eq!(
        storage.resolve_idempotency("failed-key", "failed-digest", &scope),
        Ok(None)
    );

    let receipt = storage
        .commit_version(
            request("memory-1", "v2", 2, Some("v1"), "c", "key-2", "digest-2"),
            &scope,
        )
        .expect("next commit");

    assert_eq!(receipt.commit_sequence, CommitSequence(2));
    assert_eq!(storage.snapshot_log().len(), 2);
}

#[test]
fn idempotent_replay_returns_original_receipt_without_writing() {
    let mut storage = InMemoryStorage::fixture();
    let scope = test_scope();

    let original = request("memory-1", "v1", 1, None, "a", "same-key", "same-digest");

    let first = storage
        .commit_version(original.clone(), &scope)
        .expect("initial commit");

    let log_length = storage.snapshot_log().len();

    let replay = storage
        .commit_version(original, &scope)
        .expect("idempotent replay");

    assert_eq!(replay, first);
    assert_eq!(storage.snapshot_log().len(), log_length);

    let next = storage
        .commit_version(
            request("memory-2", "v2", 1, None, "b", "other-key", "other-digest"),
            &scope,
        )
        .expect("next commit");

    assert_eq!(next.commit_sequence, CommitSequence(2));
}

#[test]
fn idempotency_key_with_different_digest_is_rejected() {
    let mut storage = InMemoryStorage::fixture();
    let scope = test_scope();

    storage
        .commit_version(
            request("memory-1", "v1", 1, None, "a", "same-key", "digest-1"),
            &scope,
        )
        .expect("initial commit");

    let error = storage
        .commit_version(
            request("memory-2", "v2", 1, None, "b", "same-key", "digest-2"),
            &scope,
        )
        .expect_err("digest conflict must fail");

    assert_eq!(error, StorageError::IdempotencyConflict);
    assert_eq!(storage.snapshot_log().len(), 1);
}

#[test]
fn restoring_log_continues_sequence_without_gaps() {
    let mut storage = InMemoryStorage::fixture();
    let scope = test_scope();

    storage
        .commit_version(
            request("memory-1", "v1", 1, None, "a", "key-1", "digest-1"),
            &scope,
        )
        .expect("first commit");

    storage
        .commit_version(
            request("memory-2", "v2", 1, None, "b", "key-2", "digest-2"),
            &scope,
        )
        .expect("second commit");

    let log_snapshot = storage.snapshot_log();
    let memory_snapshot = storage.snapshot_memories();
    let version_snapshot = storage.snapshot_versions();

    let mut restored =
        InMemoryStorage::restore_from_log(&log_snapshot, &memory_snapshot, &version_snapshot)
            .expect("restore valid snapshots");

    let third = restored
        .commit_version(
            request("memory-1", "v3", 2, Some("v1"), "c", "key-3", "digest-3"),
            &scope,
        )
        .expect("third commit after restore");

    assert_eq!(third.commit_sequence, CommitSequence(3));

    let page = restored
        .list_changes(Some(CommitSequence(0)), &scope, 10)
        .expect("list restored changes");

    assert_eq!(
        page.records
            .iter()
            .map(|record| record.commit_sequence.0)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );

    assert_eq!(page.next_cursor, Some(CommitSequence(3)));
}

#[test]
fn restore_rejects_a_log_with_a_gap() {
    let scope = test_scope();

    let memories = vec![
        test_memory("memory-1", &scope),
        test_memory("memory-2", &scope),
    ];

    let versions = vec![
        test_version("memory-1", "v1", 1, None, "a"),
        test_version("memory-2", "v2", 1, None, "b"),
    ];

    let gap = vec![
        (1, "memory-1".to_owned(), "v1".to_owned()),
        (3, "memory-2".to_owned(), "v2".to_owned()),
    ];

    assert_eq!(
        InMemoryStorage::restore_from_log(&gap, &memories, &versions).err(),
        Some(StorageError::InvalidSchema)
    );

    let non_initial = vec![(2, "memory-1".to_owned(), "v1".to_owned())];

    assert_eq!(
        InMemoryStorage::restore_from_log(&non_initial, &memories, &versions).err(),
        Some(StorageError::InvalidSchema)
    );
}

#[test]
fn none_expected_version_allows_only_first_commit() {
    let mut storage = InMemoryStorage::fixture();
    let scope = test_scope();

    let first = storage
        .commit_version(
            request("memory-1", "v1", 1, None, "a", "key-1", "digest-1"),
            &scope,
        )
        .expect("initial commit");

    assert_eq!(first.commit_sequence, CommitSequence(1));

    let second = storage.commit_version(
        request("memory-1", "v2", 2, None, "b", "key-2", "digest-2"),
        &scope,
    );

    assert_eq!(second, Err(StorageError::StaleVersion));
    assert_eq!(storage.snapshot_log().len(), 1);
}

#[test]
fn list_changes_obeys_cursor_limit_and_order() {
    let mut storage = InMemoryStorage::fixture();
    let scope = test_scope();

    storage
        .commit_version(
            request("memory-1", "v1", 1, None, "a", "key-1", "digest-1"),
            &scope,
        )
        .expect("first commit");

    storage
        .commit_version(
            request("memory-2", "v2", 1, None, "b", "key-2", "digest-2"),
            &scope,
        )
        .expect("second commit");

    storage
        .commit_version(
            request("memory-1", "v3", 2, Some("v1"), "c", "key-3", "digest-3"),
            &scope,
        )
        .expect("third commit");

    let first_page = storage
        .list_changes(Some(CommitSequence(0)), &scope, 2)
        .expect("first page");

    assert_eq!(
        first_page
            .records
            .iter()
            .map(|record| record.commit_sequence.0)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );

    assert_eq!(first_page.next_cursor, Some(CommitSequence(2)));

    let second_page = storage
        .list_changes(first_page.next_cursor, &scope, 2)
        .expect("second page");

    assert_eq!(
        second_page
            .records
            .iter()
            .map(|record| record.commit_sequence.0)
            .collect::<Vec<_>>(),
        vec![3]
    );

    assert_eq!(second_page.next_cursor, Some(CommitSequence(3)));

    let empty_page = storage
        .list_changes(second_page.next_cursor, &scope, 2)
        .expect("empty page");

    assert!(empty_page.records.is_empty());
    assert_eq!(empty_page.next_cursor, None);
}

#[test]
fn unprepared_publication_is_not_found() {
    let mut storage = InMemoryStorage::fixture();
    let scope = test_scope();

    let result = storage.publish_prepared("missing", None, &scope);

    assert_eq!(result, Err(StorageError::NotFoundOrNotVisible));
}

#[test]
fn prepared_version_remains_hidden_until_published() {
    let mut storage = InMemoryStorage::fixture();
    let scope = test_scope();

    let prepared = PrepareRequest {
        memory_id: id("memory-1"),
        expected_current_version: None,
        new_version: test_version("memory-1", "v1", 1, None, "a"),
        idempotency_key: "key-1".to_owned(),
        request_digest: "digest-1".to_owned(),
        publication_id: "publication-1".to_owned(),
        generation: 1,
    };

    let prepared_receipt = storage
        .prepare_version(prepared, &scope)
        .expect("prepare version");

    assert_eq!(prepared_receipt.prepared_version_id, id("v1"));

    assert_eq!(
        storage.publication_state("publication-1", &scope),
        Ok(Some(PublicationState::PreparedHidden))
    );

    assert_eq!(
        storage.read_version(&id("memory-1"), &id("v1"), &scope),
        Ok(None)
    );

    let receipt = storage
        .publish_prepared("publication-1", None, &scope)
        .expect("publish version");

    assert_eq!(receipt.commit_sequence, CommitSequence(1));

    assert_eq!(
        storage.publication_state("publication-1", &scope),
        Ok(Some(PublicationState::Published))
    );

    assert!(storage
        .read_version(&id("memory-1"), &id("v1"), &scope)
        .expect("read published version")
        .is_some());
}
