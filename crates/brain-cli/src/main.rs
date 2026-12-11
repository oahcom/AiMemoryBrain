use agent_integration::{
    ApplyOutcome, ContextDeliveryAdapter, DeliveryPayload, FileContextDeliveryAdapter,
    InMemoryContextDeliveryAdapter,
};
use memory_compiler::admission::{
    rfc3339_utc_now, AdmissionLedger, DependencyRegistrationRequest, ProducerRegistrationRequest,
};
use memory_compiler::publication_authority::AdmissionPublicationAuthority;
use memory_compiler::{
    accepted_event_from, canonical_subject_digest, ExtractionStage, Identity, IngestionStage,
    MemoryCompiler, NormalizationStage, ProducerWorkItemId, PublicationAuthority,
    PublicationDisposition, PublicationProof, StagingInput, StagingStage, WorkerLease,
    COMPILER_VERSION,
};
use memory_context::{
    build_context, ContextBudget, ContextCandidate, ContextIdentity, ContextTier,
};
use memory_domain::{
    scope_set_contains_all, CanonicalCommitRef, Claim, Event, IssuerId, Memory, MemoryLifecycle,
    MemoryVersion, OpaqueId, ScopeRef, DEV_BASELINE_ISSUER,
};
use memory_event_store::{EventClassification, EventEnvelope};
use memory_event_store_sqlite::authoritative_fence::{
    AuthoritativeForgetFence, CanonicalFenceTargetKind, D_AUTHORITY_ISSUER,
};
use memory_event_store_sqlite::{PayloadEventStoreExt, SqliteAdmissionLedger, SqliteEventStore};
use memory_runtime::activation_policy::{
    ActivationAuditRecord, ActivationCandidate, ActivationFeatures, ActivationGateContext,
    ActivationOutcome, ActivationPolicyConfig, ActivationPolicyEngine, CommitCursorAuthority,
};
use memory_runtime::{CanonicalCommitCursor, ForgetFenceCursor, PermissionEpoch};
use memory_storage::PrepareRequest;
use memory_storage_sqlite::forget::ForgetT2RetryPolicy;
use memory_storage_sqlite::CanonicalFenceTargetKind as StorageCanonicalFenceTargetKind;
use memory_storage_sqlite::SqliteMemoryStorage;
use memory_store::{MemoryStore, RevisionWrite};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Generation used for the single compiler attempt this binary makes.
const COMPILER_GENERATION: u64 = 1;

/// Embedded NT-05 defaults.
///
/// Values and calibration provenance live in a separately auditable
/// configuration file, not as Rust numeric literals.
const NT05_DEFAULTS: &str = include_str!("../recall-limits.defaults.conf");

/// External deployment configuration filename.
const NT05_CONFIG_FILENAME: &str = "recall-limits.conf";

const CLI_ACTIVATION_TOKEN_BUDGET: usize = 1_048_576;

#[derive(Deserialize)]
struct Input {
    event: Event,
    /// Raw source payload. The domain Event keeps its payload reference separately.
    payload: String,
    memory: MemoryInput,
    claim: Claim,
    context: ContextInput,
}

#[derive(Deserialize)]
struct MemoryInput {
    memory_id: OpaqueId,
    memory_version_id: OpaqueId,
    memory_kind: String,
    lifecycle_state: MemoryLifecycle,
    retention_class: String,
    sensitivity: String,
    created_at: String,
    updated_at: String,
    version_created_at: String,
    author_kind: String,
    change_reason: String,
    schema_version: String,
}

#[derive(Deserialize)]
struct ContextInput {
    context_id: OpaqueId,
    agent_id: OpaqueId,
    agent_instance_id: OpaqueId,
    session_id: OpaqueId,
    task_id: Option<OpaqueId>,
    environment_id: Option<OpaqueId>,
    purpose: String,
    schema_version: String,
}

struct TemporaryDatabase(PathBuf);

impl TemporaryDatabase {
    fn new(label: &str) -> Self {
        // A pid-only name is adopted by the next process that reuses the pid, so
        // an unnamed run could open a leftover store of its own. The nonce keeps
        // every default database a name of its own; `--store` stays the only way
        // to share one.
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Self(std::env::temp_dir().join(format!(
            "brain-cli-{label}-{}-{nanos}-{seq}.sqlite",
            std::process::id()
        )))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

mod verified_read_authority;

#[cfg(test)]
mod temporary_database_nonce {
    use super::*;

    #[test]
    fn a_reused_pid_cannot_adopt_a_leftover_default_database() {
        // Pollution: the exact file the pid-only naming selected -- a database
        // an earlier process with this pid left behind.
        let leftover =
            std::env::temp_dir().join(format!("brain-cli-storage-{}.sqlite", std::process::id()));
        let body = b"leftover from an earlier process";
        fs::write(&leftover, body).unwrap();

        let first = TemporaryDatabase::new("storage");
        let second = TemporaryDatabase::new("storage");

        assert_ne!(
            first.path(),
            leftover,
            "an unnamed run must never adopt the pid-only path"
        );
        assert_ne!(
            first.path(),
            second.path(),
            "two default databases must not share a name"
        );
        assert_eq!(
            fs::read(&leftover).unwrap(),
            body,
            "a database this process did not create must be left alone"
        );

        let first_path = first.path().to_path_buf();
        drop(first);
        assert!(
            !first_path.exists(),
            "the default database is removed on drop"
        );
        assert!(leftover.exists(), "the leftover is not ours to delete");
        fs::remove_file(&leftover).unwrap();
    }
}

impl Drop for TemporaryDatabase {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_file(self.0.with_extension("sqlite-wal"));
        let _ = fs::remove_file(self.0.with_extension("sqlite-shm"));
    }
}

/// The one default Brain database file name (`OD-01-A`).
const DEFAULT_BRAIN_DATABASE: &str = "brain.sqlite";

/// The per-run directory that owns the one default `brain.sqlite`.
///
/// `OD-01-A` puts canonical data and accepted events in one physical file, so a
/// run that names neither path must produce one database instead of two. The
/// Owner ruling of 2026-11-22 keeps a compile's durable artifact the accepted
/// event rather than a memory database, so the default lives for one run and
/// the whole directory goes away in `Drop`.
struct TemporaryBrainDirectory(PathBuf);

impl TemporaryBrainDirectory {
    fn new() -> Result<Self, String> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "brain-cli-brain-{}-{nanos}-{seq}",
            std::process::id()
        ));

        // `DirBuilder::create` (non-recursive), not `create_dir_all`: the name
        // is unique by construction, so an existing directory means the name was
        // taken and must not be adopted. On Unix, apply mode 0700 atomically at
        // creation time so there is no permissive window before `chmod`.
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&directory).map_err(|error| {
            format!(
                "cannot create temporary Brain directory {}: {error}",
                directory.display()
            )
        })?;

        Ok(Self(directory))
    }

    fn database_path(&self) -> PathBuf {
        self.0.join(DEFAULT_BRAIN_DATABASE)
    }
}

impl Drop for TemporaryBrainDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Where this run's two adapters read and write.
struct BrainDatabases {
    storage: PathBuf,
    event_store: PathBuf,
    /// Whether the caller named the memory database, which decides whether the
    /// run may describe it as caller-owned.
    store_named: bool,
    /// Held for the whole run so the default directory is removed on exit.
    /// `None` when the caller named both paths.
    _temporary: Option<TemporaryBrainDirectory>,
}

/// Resolves the pair so an unnamed path falls back to this run's one default
/// `brain.sqlite` instead of inheriting the other adapter's named path.
///
/// Inheriting would make `compile --event-store <path>` reuse one memory
/// database across runs, and the second run would fail `create_memory` on the
/// memory the first run wrote.
fn resolve_brain_databases(
    store_path: Option<PathBuf>,
    event_store_path: Option<PathBuf>,
) -> Result<BrainDatabases, String> {
    let store_named = store_path.is_some();
    let temporary = if store_path.is_none() || event_store_path.is_none() {
        Some(TemporaryBrainDirectory::new()?)
    } else {
        None
    };
    let default = temporary
        .as_ref()
        .map(TemporaryBrainDirectory::database_path);

    Ok(BrainDatabases {
        storage: store_path
            .or_else(|| default.clone())
            .ok_or_else(|| "cannot resolve default memory storage database path".to_owned())?,
        event_store: event_store_path
            .or(default)
            .ok_or_else(|| "cannot resolve default event store database path".to_owned())?,
        store_named,
        _temporary: temporary,
    })
}

/// Refuses an unusable database before either adapter opens it.
///
/// The adapters flatten every open failure into one port error, so the
/// classification has to happen here, where the cause is still a SQLite result
/// code.
fn preflight_brain_databases(storage_path: &Path, event_store_path: &Path) -> Result<(), String> {
    memory_storage_sqlite::preflight_database_path(storage_path)
        .map_err(|error| format!("memory storage SQLite preflight failed: {error}"))?;

    if storage_path != event_store_path {
        memory_storage_sqlite::preflight_database_path(event_store_path)
            .map_err(|error| format!("EventStore SQLite preflight failed: {error}"))?;
    }

    Ok(())
}

#[cfg(test)]
mod brain_database_resolution {
    use super::*;

    fn sqlite_files(directory: &Path) -> Vec<String> {
        let mut files: Vec<String> = fs::read_dir(directory)
            .expect("read the default Brain directory")
            .map(|entry| entry.expect("directory entry").file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".sqlite"))
            .collect();
        files.sort();
        files
    }

    /// `OD-01-A`: both adapters, opened the way a run opens them, must leave one
    /// `*.sqlite` file -- not one each. The count is taken while the run still
    /// owns the directory, because `Drop` removes it by design.
    #[test]
    fn a_default_run_selects_exactly_one_brain_sqlite() {
        let databases = resolve_brain_databases(None, None).expect("default Brain database");
        let directory = databases
            ._temporary
            .as_ref()
            .expect("a default run owns its temporary directory")
            .0
            .clone();

        assert_eq!(
            databases.storage, databases.event_store,
            "an unnamed run must point both adapters at one file"
        );
        assert_eq!(
            databases.storage.file_name().and_then(|name| name.to_str()),
            Some(DEFAULT_BRAIN_DATABASE),
            "the one default file is named {DEFAULT_BRAIN_DATABASE}"
        );
        assert!(
            databases.storage.is_absolute(),
            "the default database must not be relative to the working directory"
        );
        assert!(!databases.store_named);

        // Opening is the two-adapter case: each `open` applies its own schema.
        let event_store =
            SqliteEventStore::open(&databases.event_store).expect("open the default event store");
        let storage =
            SqliteMemoryStorage::open(&databases.storage).expect("open the default storage");

        assert_eq!(
            sqlite_files(&directory),
            vec![DEFAULT_BRAIN_DATABASE.to_owned()],
            "the run must produce one default database for both adapters"
        );
        assert!(databases.storage.is_file());

        drop(storage);
        drop(event_store);
    }

    /// A named path names only its own adapter: the other one still falls back
    /// to the default, which is what keeps a second `compile --event-store <same>`
    /// from colliding with the memory the first run wrote.
    #[test]
    fn a_named_path_names_only_its_own_adapter() {
        let store =
            resolve_brain_databases(Some("memory.sqlite".into()), None).expect("one named path");
        assert_eq!(store.storage, PathBuf::from("memory.sqlite"));
        assert_eq!(
            store.event_store.file_name().and_then(|name| name.to_str()),
            Some(DEFAULT_BRAIN_DATABASE)
        );
        assert_ne!(store.event_store, store.storage);
        assert!(store.store_named);
        assert!(store._temporary.is_some());

        let events =
            resolve_brain_databases(None, Some("events.sqlite".into())).expect("one named path");
        assert_eq!(events.event_store, PathBuf::from("events.sqlite"));
        assert_eq!(
            events.storage.file_name().and_then(|name| name.to_str()),
            Some(DEFAULT_BRAIN_DATABASE)
        );
        assert_ne!(events.storage, events.event_store);
        assert!(!events.store_named);
        assert!(events._temporary.is_some());

        let both = resolve_brain_databases(Some("a.sqlite".into()), Some("b.sqlite".into()))
            .expect("two named paths");
        assert!(both._temporary.is_none());
        assert_eq!(both.storage, PathBuf::from("a.sqlite"));
        assert_eq!(both.event_store, PathBuf::from("b.sqlite"));
    }

    /// The 2026-11-22 ruling survives: the default database exists only for the
    /// run that created it.
    #[test]
    fn the_default_directory_is_removed_when_the_run_ends() {
        let databases = resolve_brain_databases(None, None).expect("default Brain database");
        let directory = databases
            ._temporary
            .as_ref()
            .expect("a default run owns its temporary directory")
            .0
            .clone();

        let storage =
            SqliteMemoryStorage::open(&databases.storage).expect("open the default storage");
        assert!(databases.storage.is_file());

        drop(storage);
        drop(databases);

        assert!(
            !directory.exists(),
            "the default Brain directory must not outlive the run"
        );
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("brain: {error}");
        std::process::exit(1);
    }
}

/// Everything the compiler stage needs from the CLI input. The derivative is
/// staged hidden in storage before the gate runs, so the proof can report the
/// durable preparation state instead of guessing it.
struct CompilerStageRequest<'a> {
    /// The row read back out of `compile_outbox`. The compiler input is built
    /// from this and nothing else, so `compile_intent_durable` is a fact about
    /// the database rather than a flag the caller sets.
    intent: &'a memory_event_store_sqlite::PendingCompileIntent,
    event_id: &'a OpaqueId,
    source_ref: &'a OpaqueId,
    scope: &'a [ScopeRef],
    source_version_id: &'a OpaqueId,
    derivative_version: MemoryVersion,
    publication_id: &'a str,
    storage_path: &'a Path,
    admission_path: &'a Path,
    /// Issue a durable dev-baseline canonical commit record for this run's
    /// derivative. Off by default so the ordinary path keeps the legacy pending
    /// reference and the unchanged `blocked` disposition.
    issue_canonical_commit: bool,
}

struct CompilerStageOutcome {
    disposition: PublicationDisposition,
    proof: PublicationProof,
}

impl CompilerStageOutcome {
    /// A single line naming the disposition and, when publication is refused,
    /// the flag that caused it. Three flags have no authoritative issuer yet
    /// (OWNER-DECISION-PUBLICATION-RECORD-001 D3), so `Blocked` is the expected
    /// outcome of a real run.
    fn notice(&self) -> String {
        let false_flags = false_flags(&self.proof);
        let blocking = false_flags.first().copied().unwrap_or("none");
        match self.disposition {
            PublicationDisposition::Published => {
                "compiler stage published: all six boolean publication flags are true".to_owned()
            }
            PublicationDisposition::Blocked => format!(
                "compiler stage blocked: publication not authorized; blocking flag: {blocking}; false flags: [{}]",
                false_flags.join(", ")
            ),
            PublicationDisposition::Suppressed => format!(
                "compiler stage suppressed: publication not authorized; blocking flag: {blocking}; false flags: [{}]",
                false_flags.join(", ")
            ),
            PublicationDisposition::Failed => {
                "compiler stage failed: storage visibility advancement failed".to_owned()
            }
        }
    }
}

/// The six boolean proof flags in the order `PublicationGate` evaluates them,
/// so the first `false` entry is exactly the flag that produced the disposition.
fn false_flags(proof: &PublicationProof) -> Vec<&'static str> {
    [
        ("producer_admitted", proof.producer_admitted),
        (
            "dependency_closure_complete",
            proof.dependency_closure_complete,
        ),
        (
            "canonical_commit_confirmed",
            proof.canonical_commit_confirmed,
        ),
        ("storage_prepared_hidden", proof.storage_prepared_hidden),
        (
            "publication_participant_admitted",
            proof.publication_participant_admitted,
        ),
        (
            "protected_visibility_authorized",
            proof.protected_visibility_authorized,
        ),
    ]
    .into_iter()
    .filter(|(_, value)| !value)
    .map(|(name, _)| name)
    .collect()
}

fn event_classification(value: &str) -> EventClassification {
    match value.to_ascii_lowercase().as_str() {
        "observed" => EventClassification::Observed,
        "reported" => EventClassification::Reported,
        "planned" => EventClassification::Planned,
        "predicted" => EventClassification::Predicted,
        "attempted" => EventClassification::Attempted,
        "outcome" => EventClassification::Outcome,
        "administrative" => EventClassification::Administrative,
        _ => EventClassification::Unknown,
    }
}

fn identifier(value: impl Into<String>) -> Result<OpaqueId, String> {
    OpaqueId::new(value).map_err(|error| format!("invalid identifier: {error:?}"))
}

/// Runs the compiler publication stage through the production adapter.
///
/// This seeds the local admission ledger and stages the derivative hidden, then
/// lets `MemoryCompiler::compile` decide. Publication itself is expected to be
/// refused: the adapter may not authorize what no issuer has authorized.
///
/// Storage and admission are process-scoped by default. `storage_path` is the
/// caller's `--store` path when one was given, otherwise a `TemporaryDatabase`
/// file removed in `Drop`; `admission_path` is always temporary. The durable
/// boundary here is event acceptance and outbox delivery, not the compiler's
/// output. An Owner ruling on 2026-11-22 settled that: no cursor table, no
/// `compiled_at` column, and no compile-progress storage flags are required,
/// and the "who owns compile progress" question is not applicable to
/// `brain-cli`. `--store` is not a compile-progress flag; it names where the
/// memory database lives, which is what lets a later process read or forget it
/// (#860).
///
/// `Blocked` is therefore the normal outcome, not an unfinished hook.
fn run_compiler_stage(request: CompilerStageRequest<'_>) -> Result<CompilerStageOutcome, String> {
    let event_id = request.event_id.as_str();
    let work_item_id = ProducerWorkItemId::new(identifier(format!("work:{event_id}"))?);
    let producer_identity = identifier("producer:brain-cli")?;

    let storage = {
        let mut store = MemoryStore::new(
            SqliteMemoryStorage::open(request.storage_path)
                .map_err(|error| format!("cannot open SQLite storage: {error:?}"))?,
        );
        store
            .prepare_version(
                PrepareRequest {
                    memory_id: request.derivative_version.memory_id.clone(),
                    expected_current_version: Some(request.source_version_id.clone()),
                    new_version: request.derivative_version,
                    idempotency_key: format!("prepare:{event_id}"),
                    request_digest: format!("prepare-digest:{event_id}"),
                    publication_id: request.publication_id.to_owned(),
                    generation: COMPILER_GENERATION,
                },
                request.scope,
            )
            .map_err(|error| format!("prepare_version failed: {error:?}"))?;
        store.into_storage()
    };

    let mut admission = AdmissionLedger::new(
        SqliteAdmissionLedger::open(request.admission_path)
            .map_err(|error| format!("cannot open admission ledger: {error:?}"))?,
    );
    admission
        .initialize()
        .map_err(|error| format!("cannot initialize admission ledger: {error}"))?;
    // Built from the outbox row, not assembled here. Before this the CLI
    // computed its own digest and hard-coded `compile_intent_durable: true`,
    // which meant `IngestionStage::run`'s durable-intent guard could never fire
    // on the production path.
    let accepted = accepted_event_from(request.intent)
        .map_err(|error| format!("invalid pending compile intent: {error:?}"))?;
    let normalized = {
        let ingested = IngestionStage::run(accepted.clone(), COMPILER_GENERATION)
            .map_err(|error| format!("ingestion stage failed: {error:?}"))?;
        let extracted = ExtractionStage::run(ingested, COMPILER_GENERATION)
            .map_err(|error| format!("extraction stage failed: {error:?}"))?;
        NormalizationStage::run(extracted, COMPILER_GENERATION)
            .map_err(|error| format!("normalization stage failed: {error:?}"))?
    };
    let staging = StagingInput {
        normalized,
        derivative_id: Identity(format!("derivative:{event_id}")),
        publication_id: Identity(request.publication_id.to_owned()),
        // Admission booleans and dependency ids are derived from the durable
        // ledger inside `compile`; these placeholders are overwritten there.
        dependency_ids: Vec::new(),
        dependency_closure_complete: false,
        producer_admitted: false,
        canonical_commit_cursor_recorded: false,
    };
    // The dev-baseline issuer writes one durable record for exactly the
    // derivative this run stages. Staging is deterministic, so the preview below
    // produces the same provenance `compile` re-derives; the record commits
    // before the reference is handed to the request. Without the flag the run
    // carries the legacy pending reference, which never validates.
    let (cursor, reference) = if request.issue_canonical_commit {
        let preview = StagingStage::run(
            StagingInput {
                dependency_ids: vec![Identity(request.source_ref.as_str().to_owned())],
                dependency_closure_complete: true,
                producer_admitted: true,
                canonical_commit_cursor_recorded: true,
                ..staging.clone()
            },
            COMPILER_GENERATION,
        )
        .map_err(|error| format!("staging preview failed: {error:?}"))?;
        let subject = canonical_subject_digest(&preview.provenance)
            .map_err(|error| format!("cannot derive canonical subject digest: {error:?}"))?;
        let commit_id = identifier(format!("canonical-commit:{event_id}"))?;
        let issued = admission
            .issue_canonical_commit(
                &commit_id,
                &IssuerId::new(DEV_BASELINE_ISSUER)
                    .map_err(|error| format!("invalid issuer: {error:?}"))?,
                &subject,
                &rfc3339_utc_now(),
            )
            .map_err(|error| format!("issue_canonical_commit failed: {error}"))?;
        (commit_id, issued)
    } else {
        (
            identifier(format!("canonical-commit:{event_id}"))?,
            CanonicalCommitRef::pending_d(),
        )
    };

    admission
        .register_producer(&producer_identity, "brain-cli-registry-digest")
        .map_err(|error| format!("register_producer failed: {error}"))?;
    admission
        .register_producer_work(ProducerRegistrationRequest {
            producer_work_item_id: work_item_id.as_opaque_id().clone(),
            producer_class: "compiler".into(),
            producer_identity: producer_identity.clone(),
            source_refs: vec![request.source_ref.clone()],
            source_lineage_digest: format!("lineage:{event_id}"),
            scope_refs: request.scope.to_vec(),
            operation_id: identifier(format!("operation:{event_id}"))?,
            correlation_id: identifier(format!("correlation:{event_id}"))?,
            causation_id: None,
            admission_canonical_commit_cursor: Some(cursor),
            canonical_commit_ref: reference,
            observed_fence_cursor: identifier("fence:0")?,
            permission_epoch: identifier("permission-epoch:1")?,
            request_digest: format!("producer-request:{event_id}"),
            producer_schema_version: "1".into(),
        })
        .map_err(|error| format!("register_producer_work failed: {error}"))?;
    admission
        .register_dependency(DependencyRegistrationRequest {
            dependency_registration_id: identifier(format!("dependency:{event_id}"))?,
            artifact_ref: identifier(format!("derivative:{event_id}"))?,
            artifact_version: identifier(request.publication_id.to_owned())?,
            producer_work_item_id: work_item_id.as_opaque_id().clone(),
            derivation_run_id: identifier(format!("run:{event_id}"))?,
            source_ref: request.source_ref.clone(),
            source_version: None,
            provenance_ref: identifier(format!("provenance:{event_id}"))?,
            scope_refs: request.scope.to_vec(),
            lineage_digest: format!("lineage:{event_id}"),
            required_dependency_count: 1,
            request_digest: format!("dependency-request:{event_id}"),
        })
        .map_err(|error| format!("register_dependency failed: {error}"))?;

    // The adapter reads committed rows through its own handle; it never writes.
    let authority_admission = AdmissionLedger::new(
        SqliteAdmissionLedger::open(request.admission_path)
            .map_err(|error| format!("cannot open admission ledger: {error:?}"))?,
    );
    let authority = AdmissionPublicationAuthority::new(
        authority_admission,
        &storage,
        work_item_id.clone(),
        producer_identity.clone(),
    );

    let lease = WorkerLease {
        operation_id: Identity(format!("operation:{event_id}")),
        worker_id: Identity("brain-cli-worker".into()),
        generation: COMPILER_GENERATION,
    };

    let mut compiler = MemoryCompiler {
        authority,
        admission,
    };
    let outcome = compiler
        .compile(
            accepted,
            staging,
            lease.clone(),
            COMPILER_GENERATION,
            &work_item_id,
            &producer_identity,
        )
        .map_err(|error| format!("compiler stage failed: {error:?}"))?;
    let proof = compiler
        .authority
        .obtain_proof(&outcome.derivative, &lease)
        .map_err(|error| format!("publication proof unavailable: {error:?}"))?;

    Ok(CompilerStageOutcome {
        disposition: outcome.disposition,
        proof,
    })
}

/// Deliver a validated Brain context snapshot to the local Agent adapter.
///
/// Independent of compiler publication authorization: the adapter receives the
/// context snapshot, not the publication decision. The adapter is injected so
/// the caller owns its lifetime and persistence.
fn deliver_snapshot(
    adapter: &mut dyn ContextDeliveryAdapter,
    session_id: &str,
    snapshot: &memory_context::ContextSnapshot,
) -> Result<(u64, ApplyOutcome), String> {
    let payload = DeliveryPayload::from_snapshot(snapshot)
        .map_err(|error| format!("cannot construct delivery payload: {error:?}"))?;

    let expected_version = snapshot.context_version;

    let outcome = adapter
        .apply(session_id, payload)
        .map_err(|error| format!("adapter apply failed: {error:?}"))?;

    let applied = adapter
        .applied_snapshot(session_id)
        .ok_or_else(|| "adapter has no applied snapshot after apply".to_owned())?;

    if applied.version() != expected_version {
        return Err(format!(
            "adapter version mismatch: expected {expected_version}, got {}",
            applied.version()
        ));
    }

    Ok((applied.version(), outcome))
}

/// Select the delivery adapter for this process.
///
/// A `--delivery-root` selects the file-backed adapter, so an applied delivery
/// survives the process; without one the run stays in memory.
fn delivery_adapter(
    delivery_root: Option<&Path>,
) -> Result<Box<dyn ContextDeliveryAdapter>, String> {
    match delivery_root {
        Some(root) => FileContextDeliveryAdapter::open(root)
            .map(|adapter| Box::new(adapter) as Box<dyn ContextDeliveryAdapter>)
            .map_err(|error| format!("cannot open delivery root {}: {error:?}", root.display())),
        None => Ok(Box::new(InMemoryContextDeliveryAdapter::default())),
    }
}

/// The handler a verb dispatches to.
type CommandHandler = fn(std::iter::Skip<std::env::Args>) -> Result<(), String>;

/// Every verb `run` dispatches, paired with the handler that serves it.
///
/// The table is the only place a verb can be added, so it is also the authority
/// for what `usage` has to document: `usage_documents_every_dispatched_command`
/// in `tests/compiler_skip_is_visible.rs` reads the names back out of
/// `brain --commands` and fails when one of them is missing from the usage text.
const COMMANDS: &[(&str, CommandHandler)] = &[
    ("compile", run_compile),
    ("forget", run_forget),
    ("forget-authoritative", run_forget_authoritative),
    ("forget-t2", run_forget_t2),
    ("restore-authoritative", run_restore_authoritative),
];

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let Some(name) = args.next() else {
        return Err(usage());
    };

    // Introspection for the usage-parity test. Dispatch is a lookup in
    // `COMMANDS`, so printing it here cannot disagree with what `run` accepts.
    if name == "--commands" {
        for (command, _) in COMMANDS {
            println!("{command}");
        }

        return Ok(());
    }

    // Dispatch production CLI verbs without shifting claim-carrier line anchors.
    COMMANDS
        .iter()
        .find(|(command, _)| *command == name)
        .map_or_else(|| Err(usage()), |(_, handler)| (*handler)(args))
}

/// The `compile` verb: build a ContextSnapshot from one event envelope.
fn run_compile(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut input_path = None;
    let mut output_path = None;
    let mut event_store_path: Option<PathBuf> = None;
    let mut store_path: Option<PathBuf> = None;
    let mut delivery_root: Option<PathBuf> = None;
    let mut verbose = false;
    let mut issue_canonical_commit = false;
    let mut recall_limit: Option<usize> = None;

    let mut recall_max_scan_bytes: Option<usize> = None;
    let mut recall_max_versions: Option<usize> = None;
    let mut recall_max_tokens: Option<usize> = None;
    let mut recall_max_candidates: Option<usize> = None;
    let mut recall_timeout_ms: Option<u64> = None;

    let mut recall_config_path: Option<PathBuf> = None;

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--input" => input_path = args.next(),
            "--out" => output_path = args.next(),
            "--event-store" => {
                event_store_path = Some(
                    args.next()
                        .ok_or_else(|| "--event-store requires a path".to_owned())?
                        .into(),
                );
            }
            // Memory storage is process-scoped unless the caller names a path.
            // A named path is durable and is what makes the memory reachable
            // from a later process (`brain forget --store <path>`).
            "--store" => {
                store_path = Some(
                    args.next()
                        .ok_or_else(|| "--store requires a path".to_owned())?
                        .into(),
                );
            }
            "--delivery-root" => {
                delivery_root = Some(
                    args.next()
                        .ok_or_else(|| "--delivery-root requires a path".to_owned())?
                        .into(),
                );
            }
            "--verbose" => verbose = true,
            // Dev-baseline issuance. Without it the run keeps the legacy pending
            // reference and the unchanged `blocked` disposition.
            "--canonical-commit" => issue_canonical_commit = true,
            "--config" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--config requires a path".to_owned())?;

                if value.trim().is_empty() {
                    return Err("--config path must not be empty".into());
                }

                recall_config_path = Some(PathBuf::from(value));
            }
            "--recall-limit" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--recall-limit requires a value".to_owned())?;

                recall_limit = Some(parse_positive::<usize>("--recall-limit", &value)?);
            }
            // NT-05 budgets. Each is an explicit override of the embedded
            // default; zero is refused so a bound can never mean "unbounded".
            "--recall-max-scan-bytes" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--recall-max-scan-bytes requires a value".to_owned())?;

                recall_max_scan_bytes =
                    Some(parse_positive::<usize>("--recall-max-scan-bytes", &value)?);
            }
            "--recall-max-versions" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--recall-max-versions requires a value".to_owned())?;

                recall_max_versions =
                    Some(parse_positive::<usize>("--recall-max-versions", &value)?);
            }
            "--recall-max-tokens" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--recall-max-tokens requires a value".to_owned())?;

                recall_max_tokens = Some(parse_positive::<usize>("--recall-max-tokens", &value)?);
            }
            "--recall-max-candidates" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--recall-max-candidates requires a value".to_owned())?;

                recall_max_candidates =
                    Some(parse_positive::<usize>("--recall-max-candidates", &value)?);
            }
            "--recall-timeout-ms" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--recall-timeout-ms requires a value".to_owned())?;

                recall_timeout_ms = Some(parse_positive::<u64>("--recall-timeout-ms", &value)?);
            }
            "--recall-partition" => {
                // Production recall is lexical and has no FTS5 partition to
                // watermark. The flag is refused rather than silently ignored.
                return Err(format!(
                    "--recall-partition is no longer supported: production recall is lexical and FTS5 is not an admission input\n{}",
                    usage()
                ));
            }
            _ => return Err(format!("unknown argument: {argument}\n{}", usage())),
        }
    }

    let input_path = input_path.ok_or_else(usage)?;
    let output_path = output_path.ok_or_else(usage)?;

    // Built and validated before any file or database work: a zero budget is a
    // configuration error, not something to discover mid-scan.
    let recall_cli_overrides = LexicalFallbackOverrides {
        recall_limit,
        max_scan_bytes: recall_max_scan_bytes,
        max_versions: recall_max_versions,
        max_tokens: recall_max_tokens,
        max_candidates: recall_max_candidates,
        timeout_ms: recall_timeout_ms,
    };

    let recall_configuration =
        load_recall_configuration(recall_config_path.as_deref(), recall_cli_overrides)?;

    let recall_limit = recall_configuration.recall_limit;
    let lexical_limits = recall_configuration.lexical_limits;

    let input_bytes = fs::read(&input_path)
        .map_err(|error| format!("cannot read input {}: {error}", input_path))?;
    let input: Input = serde_json::from_slice(&input_bytes)
        .map_err(|error| format!("invalid input JSON: {error}"))?;

    // An empty scope must reach EventStore::accept so its own scope
    // validation rejects the attempted acceptance. For non-empty scopes,
    // retain the existing domain validation before persisting anything.
    if !input.event.scope_refs.is_empty() {
        input
            .event
            .validate()
            .map_err(|error| format!("invalid event: {error:?}"))?;
    }
    input
        .claim
        .validate()
        .map_err(|error| format!("invalid claim: {error:?}"))?;

    let idempotency_key = match input.event.idempotency_key.as_deref() {
        Some(key) if !key.trim().is_empty() => key.to_owned(),
        Some(_) => return Err("event.idempotency_key must not be empty".into()),
        None => {
            // A missing key falls back to the stable event identity. This is
            // safe for retries of the same event and does not merge different
            // event IDs under the fixed brain-cli producer identity.
            format!("brain-cli:{}", input.event.event_id.as_str())
        }
    };

    // One Brain, one file (`OD-01-A`): a path that was not given falls back to
    // this run's default `brain.sqlite`, and with neither flag both adapters
    // share it. A named path is never copied onto the unnamed adapter.
    let brain_databases = resolve_brain_databases(store_path, event_store_path)?;
    let event_database_path = brain_databases.event_store.as_path();
    let storage_database_path = brain_databases.storage.as_path();

    preflight_brain_databases(storage_database_path, event_database_path)?;

    let mut event_store = SqliteEventStore::open(event_database_path).map_err(|error| {
        format!(
            "cannot open EventStore SQLite database {}: {error:?}",
            event_database_path.display()
        )
    })?;

    let envelope = EventEnvelope {
        event_kind: input.event.event_kind.clone(),

        // Event has no source_type field. The explicit producer adapter
        // identifies this ingress path rather than inventing source metadata.
        source_type: "brain-cli".into(),

        source_id: input.event.source_id.clone(),

        // Stable producer identity makes idempotency keys comparable across
        // independent CLI processes.
        producer_actor_ref: identifier("producer:brain-cli")?,

        scope_refs: input.event.scope_refs.clone(),
        event_time: input.event.occurred_at.clone(),
        payload_ref: input.event.payload_ref.clone(),
        payload_digest: format!("sha256:{}", sha256_hex(input.payload.as_bytes())),
        classification: event_classification(&input.event.classification),
        idempotency_key: idempotency_key.clone(),
        retention_class: input.event.retention_class.clone(),

        // Event has no correlation_id field. Deriving it from event identity
        // is deterministic, non-empty, and stable across retries.
        correlation_id: identifier(format!("correlation:{}", input.event.event_id.as_str()))?,
    };

    // EventStore is the durable acceptance boundary, not an authorization
    // authority. Its scope argument is the event's declared scope.
    // Payload custody, not bare acceptance: `pending_compile_intents` joins
    // `event_payloads`, so a bare `accept` leaves the outbox row unreachable
    // to the compile read path.
    let accepted_receipt = event_store
        .accept_with_payload(envelope, input.payload.as_bytes(), &input.event.scope_refs)
        .map_err(|error| format!("event-store accept failed: {error:?}"))?;

    // Read the accepted row back through the outbox join. Keeping the receipt
    // in memory would prove acceptance happened but say nothing about whether
    // the compile read path can see it, which is the path the compiler uses.
    let pending = event_store
        .pending_compile_intents()
        .map_err(|error| format!("cannot read compile outbox: {error:?}"))?;
    let pending_intent = pending
        .iter()
        .find(|intent| intent.receipt().receipt_id == accepted_receipt.receipt_id)
        .ok_or_else(|| {
            format!(
                "accepted receipt {} has no pending compile intent",
                accepted_receipt.receipt_id.as_str()
            )
        })?;

    if verbose {
        eprintln!(
            "accepted receipt: {} (outbox row {})",
            accepted_receipt.receipt_id.as_str(),
            pending_intent.outbox_row()
        );
    }

    // EventStore acceptance succeeded. Continue with the existing domain
    // validation and Memory/Version/Context pipeline.
    input
        .event
        .validate()
        .map_err(|error| format!("invalid event: {error:?}"))?;

    let content_digest = sha256_hex(input.payload.as_bytes());
    let scope = input.event.scope_refs.clone();
    let source_version_id = input.memory.memory_version_id.clone();
    let publication_id = format!("publication:{}", input.event.event_id.as_str());
    let derivative_version_id = format!("{}:derivative", source_version_id.as_str());
    let derivative_version = MemoryVersion {
        memory_version_id: OpaqueId::new(derivative_version_id.clone())
            .map_err(|error| format!("invalid derivative version id: {error:?}"))?,
        memory_id: input.memory.memory_id.clone(),
        version_number: 2,
        parent_version_id: Some(source_version_id.clone()),
        created_at: input.memory.version_created_at.clone(),
        author_kind: "compiler".into(),
        change_reason: "compiler derivative".into(),
        claims: vec![input.claim.clone()],
        entity_refs: Vec::new(),
        relation_refs: Vec::new(),
        source_refs: vec![input.event.source_id.clone()],
        provenance_refs: Vec::new(),
        content_digest: format!("{content_digest}:derivative"),
        schema_version: input.memory.schema_version.clone(),
    };
    derivative_version
        .validate()
        .map_err(|error| format!("invalid derivative version: {error:?}"))?;

    let memory = Memory::from_parts_unchecked(
        input.memory.memory_id.clone(),
        input.memory.memory_kind,
        input.event.scope_refs.clone(),
        None,
        input.memory.lifecycle_state,
        input.memory.retention_class,
        input.memory.sensitivity,
        input.memory.created_at,
        input.memory.updated_at,
    );
    memory
        .validate()
        .map_err(|error| format!("invalid memory: {error:?}"))?;

    let revision = MemoryVersion {
        memory_version_id: input.memory.memory_version_id,
        memory_id: memory.memory_id.clone(),
        version_number: 1,
        parent_version_id: None,
        created_at: input.memory.version_created_at,
        author_kind: input.memory.author_kind,
        change_reason: input.memory.change_reason,
        claims: vec![input.claim],
        entity_refs: Vec::new(),
        relation_refs: Vec::new(),
        source_refs: vec![input.event.source_id.clone()],
        provenance_refs: Vec::new(),
        content_digest: content_digest.clone(),
        schema_version: input.memory.schema_version,
    };
    revision
        .validate()
        .map_err(|error| format!("invalid memory version: {error:?}"))?;

    // Same file as the event store above: the memory this run writes lives in
    // the run's one `brain.sqlite`, and an unnamed run still leaves nothing
    // behind because the whole directory is RAII. `--store` names a caller-
    // owned path this process never deletes, so `brain forget --store <path>`
    // can reach it.
    let identity = ContextIdentity {
        context_id: input.context.context_id.clone(),
        scope_refs: input.event.scope_refs.clone(),
        agent_id: input.context.agent_id.clone(),
        agent_instance_id: input.context.agent_instance_id.clone(),
        session_id: input.context.session_id.clone(),
        task_id: input.context.task_id.clone(),
        environment_id: input.context.environment_id.clone(),
        purpose: input.context.purpose.clone(),
        schema_version: input.context.schema_version.clone(),
    };

    let sqlite = SqliteMemoryStorage::open(storage_database_path).map_err(|error| {
        format!(
            "cannot open SQLite storage {}: {error:?}",
            storage_database_path.display()
        )
    })?;

    let mut store = MemoryStore::new(sqlite);

    store
        .create_memory(memory.clone(), &input.event.scope_refs)
        .map_err(|error| format!("create_memory failed: {error:?}"))?;

    store
        .write_revision(
            RevisionWrite {
                memory_id: memory.memory_id.clone(),
                expected_current_version: None,
                revision,
                idempotency_key,
                request_digest: content_digest,
            },
            &input.event.scope_refs,
        )
        .map_err(|error| format!("write_revision failed: {error:?}"))?;

    // Authorization snapshot: captured before any production candidate
    // collection. It carries the authority watermarks and namespace-level fence
    // state; it deliberately makes no claim about candidate-level targets,
    // which need concrete Memory/Version ids and are validated below.
    let authority_snapshot =
        read_authority_snapshot(storage_database_path, event_database_path, &identity)?;

    let tokens = recall_tokens_from_text(&input.payload)?;

    let (store, collection) =
        collect_lexical_candidates(store, &identity, &tokens, recall_limit, &lexical_limits)?;

    // Keep the storage alive until candidate collection has completed.
    drop(store);

    // Candidate target validation: only possible after lexical collection
    // because the fence queries are keyed by the Memory and Version ids just
    // discovered. No candidate reaches activation before this completes.
    let target_validation = validate_candidate_fences(
        storage_database_path,
        event_database_path,
        &collection.candidates,
    )?;

    let authority = merge_authority_snapshot(
        authority_snapshot,
        target_validation,
        &collection.candidates,
    );

    let (activation_candidates, activation_audit) =
        gate_candidates_with_activation_policy_and_cursors(
            &collection.candidates,
            Some(&collection.commit_cursors),
            &identity,
            &authority,
            if collection.complete {
                memory_runtime::verified_read::GapState::KnownNoGap
            } else {
                memory_runtime::verified_read::GapState::Unknown
            },
        )?;

    let mut audit_name = std::ffi::OsString::from(&output_path);
    audit_name.push(".activation-audit.jsonl");
    let audit_path = PathBuf::from(audit_name);

    if verbose {
        eprintln!(
            "activation_policy: retained={} audited={}",
            activation_candidates.len(),
            activation_audit.len(),
        );
    }

    let retained_memory_ids: BTreeSet<String> = activation_candidates
        .iter()
        .map(|candidate| candidate.memory_id.as_str().to_owned())
        .collect();

    let snapshot = build_context(
        identity.clone(),
        1,
        ContextBudget {
            max_entries: 64,
            max_rendered_bytes: 1_048_576,
        },
        activation_candidates,
    )
    .map_err(|error| format!("build_context failed: {error:?}"))?;

    // The admission ledger is per-run scratch, not a durable artifact: every
    // row it holds is keyed by this event (`work:{event_id}`,
    // `dependency:{event_id}`, `operation:{event_id}`), and no other verb reads
    // it. Making it durable would make the second compile of the same event
    // fail on a unique key rather than re-decide admission. So it stays
    // temporary; only the memory store is what a later process needs.
    let admission_database = TemporaryDatabase::new("admission");
    let stage = run_compiler_stage(CompilerStageRequest {
        intent: pending_intent,
        event_id: &input.event.event_id,
        source_ref: &input.event.source_id,
        scope: &scope,
        source_version_id: &source_version_id,
        derivative_version,
        publication_id: &publication_id,
        storage_path: storage_database_path,
        admission_path: admission_database.path(),
        issue_canonical_commit,
    })?;
    let notice = stage.notice();

    let mut sidecar_name = std::ffi::OsString::from(&output_path);
    sidecar_name.push(".compiler-status");
    let sidecar_path = PathBuf::from(sidecar_name);
    let sidecar_content = format!("{notice}\n");

    let output = snapshot
        .serialize()
        .map_err(|error| format!("cannot serialize ContextSnapshot: {error:?}"))?;

    // The scan reports its own completeness: a budget that fired leaves a
    // deterministic prefix, never a silent "complete".
    let completeness_label = if collection.complete {
        "complete"
    } else {
        "truncated"
    };

    if verbose {
        eprintln!(
            "candidate_collection: raw_hits={} distinct_memories={} scope_rejected={} completeness={} candidates={} scanned_versions={} scanned_bytes={} stop_reason={:?}",
            collection.raw_hits,
            collection.distinct_memories,
            collection.scope_rejected,
            completeness_label,
            collection.candidates.len(),
            collection.scanned_versions,
            collection.scanned_bytes,
            collection.stop_reason,
        );
    }

    let scope_bytes = serde_json::to_vec(&input.event.scope_refs)
        .map_err(|error| format!("cannot serialize scope fingerprint: {error}"))?;

    let scope_fingerprint = sha256_hex(&scope_bytes);

    let sample = serde_json::json!({
        "event_id": input.event.event_id.as_str(),
        "store": storage_database_path.display().to_string(),
        "scope_fingerprint": scope_fingerprint,
        "query_source": "event.payload",
        "completeness": completeness_label,
        "raw_hits": collection.raw_hits,
        "distinct_memories": collection.distinct_memories,
        "candidate_count": collection.candidates.len(),
        "scope_rejected": collection.scope_rejected,
    });

    let mut samples_name = std::ffi::OsString::from(output_path.as_str());
    samples_name.push(".candidate-samples.jsonl");

    let samples_path = PathBuf::from(samples_name);
    let sample_line = serde_json::to_string(&sample)
        .map_err(|error| format!("cannot serialize candidate sample: {error}"))?;

    // Final authority revalidation runs BEFORE any artifact is persisted to
    // disk so concurrent forgets or epoch advances leave zero output or
    // orphaned sidecars behind.
    // Because nothing has been written by this invocation yet, do NOT delete
    // pre-existing outputs or append-only JSONL logs from earlier runs.
    revalidate_cli_authority_snapshot(
        storage_database_path,
        event_database_path,
        &identity,
        &collection.candidates,
        &authority,
        &retained_memory_ids,
    )?;

    // POSIX multi-file atomic persistence: write each artifact via same-dir
    // 0600 temp file + fsync + atomic rename + parent dir fsync, publishing
    // sidecars before the primary output file.
    if let Err(error) = persist_activation_audit(&audit_path, &activation_audit) {
        return Err(cleanup_compile_artifacts(
            Path::new(&output_path),
            &sidecar_path,
            error,
        ));
    }
    if let Err(error) = atomic_append_jsonl(&samples_path, &[sample_line]) {
        return Err(cleanup_compile_artifacts(
            Path::new(&output_path),
            &sidecar_path,
            format!(
                "cannot persist candidate samples {}: {error}",
                samples_path.display()
            ),
        ));
    }
    if let Err(error) = atomic_write_file(&sidecar_path, sidecar_content.as_bytes()) {
        return Err(cleanup_compile_artifacts(
            Path::new(&output_path),
            &sidecar_path,
            format!(
                "cannot write compiler status {}: {error}",
                sidecar_path.display()
            ),
        ));
    }
    if let Err(error) = atomic_write_file(Path::new(&output_path), output.as_bytes()) {
        return Err(cleanup_compile_artifacts(
            Path::new(&output_path),
            &sidecar_path,
            format!("cannot write output {}: {error}", output_path),
        ));
    }

    // Context delivery is independent of the compiler publication gate.
    // Delivery failures are observable but must not change CLI success.
    let session_id = snapshot.identity.session_id.as_str();
    let delivery = delivery_adapter(delivery_root.as_deref())
        .and_then(|mut adapter| deliver_snapshot(adapter.as_mut(), session_id, &snapshot));
    match delivery {
        Ok((version, ApplyOutcome::Applied | ApplyOutcome::AlreadyApplied)) => {
            eprintln!("delivery applied remotely: session={session_id} version={version}");
        }
        Ok((
            version,
            ApplyOutcome::MaterializedLocally | ApplyOutcome::AlreadyMaterializedLocally,
        )) => {
            eprintln!("delivery materialized locally: session={session_id} version={version}");
        }
        Err(reason) => {
            eprintln!("delivery failed: {reason}");
        }
    }

    eprintln!("{notice}");

    if verbose {
        eprintln!("memory-domain: Event, Memory, Claim and MemoryVersion validated");
        if brain_databases.store_named {
            eprintln!(
                "memory-storage-sqlite: persisted revision to {} (caller-owned, kept)",
                storage_database_path.display()
            );
        } else {
            eprintln!(
                "memory-storage-sqlite: persisted revision to temporary Brain database {}",
                storage_database_path.display()
            );
        }
        eprintln!(
            "memory-store: create_memory -> write_revision -> lexical recall -> read_current succeeded"
        );
        eprintln!(
            "memory-context: build_context produced {} entr(y/ies)",
            snapshot.total_entries()
        );
        eprintln!("memory-compiler reference version: {COMPILER_VERSION}");
        eprintln!("output: {} ({} bytes)", output_path, output.len());
    }

    Ok(())
}

fn run_forget(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut store_path: Option<PathBuf> = None;
    let mut scope_path: Option<PathBuf> = None;
    let mut memory_id: Option<String> = None;
    let mut forget_reason: Option<String> = None;
    let mut principal_id: Option<String> = None;
    let mut tenant_id: Option<String> = None;
    let mut nonce: Option<String> = None;

    while let Some(arg) = args.next() {
        let value = || format!("missing value for {arg}");

        match arg.as_str() {
            "--store" => store_path = Some(PathBuf::from(args.next().ok_or_else(value)?)),
            "--scope" => scope_path = Some(PathBuf::from(args.next().ok_or_else(value)?)),
            "--forget" => memory_id = Some(args.next().ok_or_else(value)?),
            "--forget-reason" => forget_reason = Some(args.next().ok_or_else(value)?),
            "--principal" => principal_id = Some(args.next().ok_or_else(value)?),
            "--tenant" => tenant_id = Some(args.next().ok_or_else(value)?),
            "--nonce" => nonce = Some(args.next().ok_or_else(value)?),
            "--d-fence-generation" | "--d-commit-cursor" | "--i-permission-epoch" => {
                return Err(format!(
                    "U-05 §3.1 violation: operator-supplied D-authoritative values are rejected; \
                     forget only projects a D-issued fence. Rejected argument: {arg}"
                ));
            }
            _ => return Err(usage()),
        }
    }

    let store_path = store_path.ok_or_else(usage)?;
    let scope_path = scope_path.ok_or_else(usage)?;
    let memory_id = identifier(memory_id.ok_or_else(usage)?)?;

    let non_empty = |value: Option<String>, flag: &str| {
        value
            .filter(|item| !item.trim().is_empty())
            .ok_or_else(|| format!("{flag} must be non-empty"))
    };

    let forget_reason = non_empty(forget_reason, "--forget-reason")?;
    let principal_id = non_empty(principal_id, "--principal")?;
    let tenant_id = non_empty(tenant_id, "--tenant")?;
    let nonce = non_empty(nonce, "--nonce")?;

    let scope_json = std::fs::read_to_string(&scope_path)
        .map_err(|error| format!("cannot read {}: {error}", scope_path.display()))?;
    let scope: Vec<ScopeRef> = serde_json::from_str(&scope_json)
        .map_err(|error| format!("invalid scope file: {error}"))?;

    // Target scoping lives in one place: the bare scope grants any target in
    // the tenant, and the suffixed form grants exactly this memory.
    let required_scopes = vec![
        memory_authorization::scope::MEMORY_FORGET.to_owned(),
        format!(
            "{}:{}",
            memory_authorization::scope::MEMORY_FORGET,
            memory_id.as_str()
        ),
    ];

    let mut storage = SqliteMemoryStorage::open(&store_path)
        .map_err(|error| format!("failed to open memory store: {error:?}"))?;

    let sequence = storage
        .forget_t1_authorized(
            &memory_id,
            &forget_reason,
            &scope,
            &memory_storage_sqlite::forget::ForgetAuthorization {
                principal_id: &principal_id,
                tenant_id: &tenant_id,
                nonce: &nonce,
                required_scopes: &required_scopes,
            },
        )
        .map_err(|error| format!("forget failed: {error:?}"))?;

    println!("forget:");
    println!("  memory_id: {}", memory_id.as_str());
    println!("  fence_sequence: {sequence}");
    println!("  authorization: re-read in the write transaction");

    Ok(())
}

/// The T2 consumer `forget_cleanup_tasks` never had: physical reclaim plus the
/// canary verdict for one already-fenced memory.
fn run_forget_t2(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut store_path: Option<PathBuf> = None;
    let mut memory_id: Option<String> = None;
    let mut canary: Option<String> = None;
    let mut canary_file: Option<PathBuf> = None;
    let mut retry_policy = ForgetT2RetryPolicy::default();

    while let Some(arg) = args.next() {
        let value = || format!("missing value for {arg}");

        match arg.as_str() {
            "--store" => store_path = Some(PathBuf::from(args.next().ok_or_else(value)?)),
            "--forget" => memory_id = Some(args.next().ok_or_else(value)?),
            "--canary" => canary = Some(args.next().ok_or_else(value)?),
            "--canary-file" => canary_file = Some(PathBuf::from(args.next().ok_or_else(value)?)),
            "--retry-attempts" => {
                retry_policy.max_attempts =
                    parse_positive::<u32>("--retry-attempts", &args.next().ok_or_else(value)?)?;
            }
            "--retry-initial-backoff-ms" => {
                retry_policy.initial_backoff = Duration::from_millis(parse_positive::<u64>(
                    "--retry-initial-backoff-ms",
                    &args.next().ok_or_else(value)?,
                )?);
            }
            "--retry-max-backoff-ms" => {
                retry_policy.max_backoff = Duration::from_millis(parse_positive::<u64>(
                    "--retry-max-backoff-ms",
                    &args.next().ok_or_else(value)?,
                )?);
            }
            _ => return Err(usage()),
        }
    }

    if retry_policy.initial_backoff > retry_policy.max_backoff {
        return Err("--retry-initial-backoff-ms must not exceed --retry-max-backoff-ms".to_owned());
    }

    let store_path = store_path.ok_or_else(usage)?;
    let memory_id = identifier(memory_id.ok_or_else(usage)?)?;
    let canary = match (canary_file, canary) {
        (Some(path), _) => read_restricted_secret_file(&path, "--canary-file")?,
        (None, Some(inline)) => inline,
        (None, None) => return Err(usage()),
    };

    if canary.is_empty() {
        return Err("--canary must be non-empty".to_owned());
    }

    memory_storage_sqlite::preflight_database_path(&store_path)
        .map_err(|error| format!("memory store preflight failed: {error}"))?;

    let mut storage = SqliteMemoryStorage::open(&store_path)
        .map_err(|error| format!("failed to open memory store: {error:?}"))?;

    let report = storage
        .forget_t2_with_retry(&memory_id, canary.as_bytes(), retry_policy, |alert| {
            let retry = alert
                .retry_in
                .map(|delay| delay.as_millis().to_string())
                .unwrap_or_else(|| "exhausted".to_owned());

            eprintln!(
                "ALERT forget-t2 contention: memory_id={} attempt={}/{} busy={} retry_in_ms={}",
                alert.memory_id, alert.attempt, alert.max_attempts, alert.busy, retry,
            );
        })
        .map_err(|error| format!("forget-t2 failed: {error:?}"))?;

    let outcome = report.outcome;
    let verified = outcome.cleanup_state == "done";

    println!("forget_t2:");
    println!("  memory_id: {}", memory_id.as_str());
    println!("  fence_sequence: {}", outcome.fence_sequence);
    println!("  attempts: {}", report.attempts);
    println!("  erased_documents: {}", outcome.erased_documents);
    println!("  wal_log_frames: {}", outcome.wal_log_frames);
    println!("  checkpointed_frames: {}", outcome.checkpointed_frames);
    println!("  canary_hits: {}", outcome.canary_hits);
    println!("  cleanup_state: {}", outcome.cleanup_state);
    println!(
        "  artifact_purge: {}",
        if verified { "verified" } else { "unverified" }
    );
    println!("  durability_claim: L3_SQLITE_ARTIFACT_PURGE");

    if verified {
        Ok(())
    } else {
        Err(format!(
            "forget-t2 left the cleanup task pending: {} canary hit(s) survived",
            outcome.canary_hits
        ))
    }
}

fn run_forget_authoritative(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut store_path: Option<PathBuf> = None;
    let mut scope_path: Option<PathBuf> = None;
    let mut memory_id: Option<String> = None;
    let mut version_id: Option<String> = None;
    let mut forget_reason: Option<String> = None;

    while let Some(arg) = args.next() {
        let value = || format!("missing value for {arg}");

        match arg.as_str() {
            "--store" => {
                store_path = Some(PathBuf::from(args.next().ok_or_else(value)?));
            }
            "--scope" => {
                scope_path = Some(PathBuf::from(args.next().ok_or_else(value)?));
            }
            "--forget" => {
                memory_id = Some(args.next().ok_or_else(value)?);
            }
            "--forget-version" => {
                version_id = Some(args.next().ok_or_else(value)?);
            }
            "--d-fence-generation" | "--d-commit-cursor" | "--i-permission-epoch" => {
                return Err(format!(
                    "U-05 §3.1 violation: operator-supplied D-authoritative values are rejected; \
                     applying an authoritative forget fence requires a D signing channel. \
                     The CLI cannot act as a D authority or manufacture D-issued values. \
                     Rejected argument: {arg}"
                ));
            }
            "--forget-reason" => {
                forget_reason = Some(args.next().ok_or_else(value)?);
            }
            _ => return Err(usage()),
        }
    }

    let _store_path = store_path.ok_or_else(usage)?;
    let _scope_path = scope_path.ok_or_else(usage)?;
    let _memory_id = identifier(memory_id.ok_or_else(usage)?)?;

    if let Some(version_id) = version_id {
        let _version_id = identifier(version_id)?;
    }

    let _reason_digest = forget_reason
        .filter(|reason| !reason.trim().is_empty())
        .ok_or_else(|| "--forget-reason must be non-empty".to_string())?;

    Err(
        "U-05 §3.1 violation: authoritative forget is unavailable through this CLI \
         because a D signing channel is required. Operator-supplied authority values \
         cannot substitute for D-issued values."
            .to_string(),
    )
}

fn decode_hex_key_32(hex_text: &str) -> Result<[u8; 32], String> {
    let trimmed = hex_text.trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "--anchor-key-file must contain exactly 64 hex characters (got {})",
            trimmed.len()
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut key = [0u8; 32];
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| "--anchor-key-file must be valid ASCII hex".to_owned())?;
        key[idx] = u8::from_str_radix(pair, 16)
            .map_err(|_| "--anchor-key-file contains non-hex characters".to_owned())?;
    }
    Ok(key)
}

fn parse_required_target_spec(
    spec: &str,
) -> Result<
    (
        memory_storage_sqlite::CanonicalFenceTargetKind,
        String,
        String,
    ),
    String,
> {
    let mut parts = spec.splitn(3, ':');
    let kind_str = parts.next().ok_or_else(|| {
        format!("invalid --require-target {spec:?}: expected <Memory|Version>:<target_id>:<namespace_key>")
    })?;
    let target_id = parts.next().ok_or_else(|| {
        format!("invalid --require-target {spec:?}: expected <Memory|Version>:<target_id>:<namespace_key>")
    })?;
    let namespace_key = parts.next().ok_or_else(|| {
        format!("invalid --require-target {spec:?}: expected <Memory|Version>:<target_id>:<namespace_key>")
    })?;
    let kind = match kind_str {
        "Memory" => memory_storage_sqlite::CanonicalFenceTargetKind::Memory,
        "Version" => memory_storage_sqlite::CanonicalFenceTargetKind::Version,
        _ => {
            return Err(format!(
                "invalid --require-target kind {kind_str:?}: expected Memory or Version"
            ));
        }
    };
    if target_id.trim().is_empty() || namespace_key.trim().is_empty() {
        return Err(format!(
            "invalid --require-target {spec:?}: target_id and namespace_key must be non-empty"
        ));
    }
    Ok((kind, target_id.to_owned(), namespace_key.to_owned()))
}

fn sqlite_file_has_table(path: &Path, table_name: &str) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let storage = match SqliteMemoryStorage::open_read_only(path) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };
    match table_name {
        "canonical_authority_watermarks" => Ok(storage.canonical_authority_watermarks().is_ok()),
        "restore_anchor_binding" => Ok(storage.restore_anchor_binding().is_ok()),
        _ => Ok(false),
    }
}

fn run_restore_authoritative(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    use memory_event_store_sqlite::authoritative_fence::AuthoritativeForgetFence;
    use memory_storage_sqlite::{
        AnchorAuthKey, AntiRollbackAnchor, AuthenticatedFileAnchorSource, MonotonicAnchorSource,
    };

    let mut fence_path = None;
    let mut backup_path = None;
    let mut live_path = None;
    let mut anchor_path = None;
    let mut anchor_key_file = None;
    let mut requested_targets: Vec<(
        memory_storage_sqlite::CanonicalFenceTargetKind,
        String,
        String,
    )> = Vec::new();
    let mut requested_namespaces: Vec<String> = Vec::new();

    while let Some(arg) = args.next() {
        let missing = || format!("missing value for {arg}");
        match arg.as_str() {
            "--fence" => fence_path = Some(args.next().ok_or_else(missing)?),
            "--backup" => backup_path = Some(args.next().ok_or_else(missing)?),
            "--live" => live_path = Some(args.next().ok_or_else(missing)?),
            "--anchor" => anchor_path = Some(args.next().ok_or_else(missing)?),
            "--anchor-key-file" => anchor_key_file = Some(args.next().ok_or_else(missing)?),
            "--require-target" => {
                let spec = args.next().ok_or_else(missing)?;
                requested_targets.push(parse_required_target_spec(&spec)?);
            }
            "--require-namespace" => {
                let ns = args.next().ok_or_else(missing)?;
                if ns.trim().is_empty() {
                    return Err("--require-namespace must be non-empty".to_owned());
                }
                requested_namespaces.push(ns);
            }
            _ => return Err(usage()),
        }
    }

    let fence_path = fence_path.ok_or_else(usage)?;
    let backup_path = backup_path.ok_or_else(usage)?;
    let live_path = live_path.ok_or_else(usage)?;
    let anchor_path = anchor_path.ok_or_else(|| {
        "restore-authoritative requires --anchor <path> (external authenticated anti-rollback anchor)"
            .to_owned()
    })?;
    let anchor_key_file = anchor_key_file.ok_or_else(|| {
        "restore-authoritative requires --anchor-key-file <path> (0600 HMAC key file)".to_owned()
    })?;

    for (label, path) in [
        ("fence", Path::new(&fence_path)),
        ("backup", Path::new(&backup_path)),
        ("live", Path::new(&live_path)),
    ] {
        memory_storage_sqlite::preflight_database_path(path)
            .map_err(|error| format!("restore-authoritative {label} preflight failed: {error}"))?;
    }

    let key_hex = read_restricted_secret_file(Path::new(&anchor_key_file), "--anchor-key-file")?;
    let key_bytes = decode_hex_key_32(&key_hex)?;
    let anchor_key = AnchorAuthKey::new(key_bytes)
        .map_err(|error| format!("invalid anchor authentication key: {error:?}"))?;
    let anchor_source = AuthenticatedFileAnchorSource::new(&anchor_path, &anchor_key);
    let external_anchor = anchor_source
        .read_anchor()
        .map_err(|error| format!("external anti-rollback anchor verification failed: {error:?}"))?;

    let fence =
        AuthoritativeForgetFence::open(&fence_path).map_err(|error| format!("{error:?}"))?;

    let mut gate = fence
        .restore_gate_from_persisted_state()
        .map_err(|error| format!("{error:?}"))?;

    if !requested_targets.is_empty() {
        let mut filtered = Vec::with_capacity(requested_targets.len());
        for (kind, target_id, namespace_key) in &requested_targets {
            let matched = gate
                .required_targets
                .iter()
                .find(|entry| {
                    entry.target_kind == *kind
                        && entry.target_id == *target_id
                        && entry.namespace_key == *namespace_key
                })
                .ok_or_else(|| {
                    format!(
                        "requested target fence {kind:?}:{target_id}:{namespace_key} is missing from authoritative fence"
                    )
                })?;
            filtered.push(matched.clone());
        }
        gate.required_targets = filtered;
    }

    if !requested_namespaces.is_empty() {
        let mut filtered = Vec::with_capacity(requested_namespaces.len());
        for ns in &requested_namespaces {
            let matched = gate
                .required_projections
                .iter()
                .find(|entry| &entry.namespace_key == ns)
                .ok_or_else(|| {
                    format!("requested namespace fence {ns:?} is missing from authoritative fence")
                })?;
            filtered.push(matched.clone());
        }
        gate.required_projections = filtered;
    }

    // Verify persisted fence authority covers the external monotonic anchor.
    let mut max_fence_gen = 0u64;
    let mut max_commit_cursor = 0u64;
    let mut max_perm_epoch = 0u64;
    for proj in &gate.required_projections {
        max_fence_gen = max_fence_gen.max(proj.d_fence_generation);
        max_commit_cursor = max_commit_cursor.max(proj.d_commit_cursor);
        max_perm_epoch = max_perm_epoch.max(proj.i_permission_epoch);
    }
    for target in &gate.required_targets {
        max_fence_gen = max_fence_gen.max(target.d_fence_generation);
        max_commit_cursor = max_commit_cursor.max(target.d_commit_cursor);
        max_perm_epoch = max_perm_epoch.max(target.i_permission_epoch);
    }
    if max_fence_gen < external_anchor.d_fence_generation
        || max_commit_cursor < external_anchor.d_commit_cursor
        || max_perm_epoch < external_anchor.i_permission_epoch
    {
        return Err(format!(
            "authoritative fence state ({max_fence_gen}, {max_commit_cursor}, {max_perm_epoch}) is stale relative to external anti-rollback anchor ({}, {}, {})",
            external_anchor.d_fence_generation,
            external_anchor.d_commit_cursor,
            external_anchor.i_permission_epoch
        ));
    }

    // Cross-check live storage authority (when live already exists with storage schema)
    // so rolling back both backup and anchor fails closed against retained live authority.
    let live_file = Path::new(&live_path);
    if sqlite_file_has_table(live_file, "canonical_authority_watermarks")? {
        let live_ro = SqliteMemoryStorage::open_read_only(live_file)
            .map_err(|error| format!("failed to inspect live storage authority: {error:?}"))?;
        let live_watermarks = live_ro
            .canonical_authority_watermarks()
            .map_err(|error| format!("failed to read live storage watermarks: {error:?}"))?;
        let live_cursor = live_ro
            .canonical_commit_cursor()
            .map_err(|error| format!("failed to read live storage commit cursor: {error:?}"))?;
        if external_anchor.d_fence_generation < live_watermarks.max_d_fence_generation
            || external_anchor.i_permission_epoch < live_watermarks.max_i_permission_epoch
            || external_anchor.d_commit_cursor < live_cursor
        {
            return Err(
                "external anti-rollback anchor is stale relative to live storage authority"
                    .to_owned(),
            );
        }
        if sqlite_file_has_table(live_file, "restore_anchor_binding")? {
            if let Some(live_binding) = live_ro
                .restore_anchor_binding()
                .map_err(|error| format!("failed to read live restore anchor binding: {error:?}"))?
            {
                if live_binding.anchor_id != external_anchor.anchor_id {
                    return Err(format!(
                        "external anchor_id {:?} does not match live storage binding {:?}",
                        external_anchor.anchor_id, live_binding.anchor_id
                    ));
                }
                if external_anchor.d_fence_generation < live_binding.d_fence_generation
                    || external_anchor.i_permission_epoch < live_binding.i_permission_epoch
                    || external_anchor.d_commit_cursor < live_binding.d_commit_cursor
                {
                    return Err(
                        "external anti-rollback anchor regressed relative to live storage binding"
                            .to_owned(),
                    );
                }
            }
        }
    }

    // Reject foreign-cluster backup if backup carries a restore_anchor_binding.
    let backup_file = Path::new(&backup_path);
    if sqlite_file_has_table(backup_file, "restore_anchor_binding")? {
        let backup_ro = SqliteMemoryStorage::open_read_only(backup_file)
            .map_err(|error| format!("failed to inspect backup anchor binding: {error:?}"))?;
        if let Some(backup_binding) = backup_ro
            .restore_anchor_binding()
            .map_err(|error| format!("failed to read backup anchor binding: {error:?}"))?
        {
            if backup_binding.anchor_id != external_anchor.anchor_id {
                return Err(format!(
                    "backup anchor_id {:?} does not match external anchor {:?}",
                    backup_binding.anchor_id, external_anchor.anchor_id
                ));
            }
        }
    }

    let namespace_count = gate.required_projections.len();
    let target_count = gate.required_targets.len();

    let purged = fence
        .restore_backup_with_gate(&backup_path, &live_path, &gate)
        .map_err(|error| format!("{error:?}"))?;

    // Unified activation: if the restored live DB contains Storage schema,
    // persist the monotonic anchor binding matching the enforced watermarks.
    if sqlite_file_has_table(live_file, "canonical_authority_watermarks")? {
        let mut restored_storage = SqliteMemoryStorage::open(live_file)
            .map_err(|error| format!("failed to reopen restored storage: {error:?}"))?;
        let watermarks = restored_storage
            .canonical_authority_watermarks()
            .map_err(|error| format!("failed to read restored watermarks: {error:?}"))?;
        let commit_cursor = restored_storage
            .canonical_commit_cursor()
            .map_err(|error| format!("failed to read restored commit cursor: {error:?}"))?;
        let effective_anchor = AntiRollbackAnchor {
            anchor_id: external_anchor.anchor_id.clone(),
            d_fence_generation: external_anchor
                .d_fence_generation
                .max(watermarks.max_d_fence_generation)
                .max(1),
            i_permission_epoch: external_anchor
                .i_permission_epoch
                .max(watermarks.max_i_permission_epoch)
                .max(1),
            d_commit_cursor: external_anchor.d_commit_cursor.max(commit_cursor).max(1),
        };
        restored_storage
            .bind_restore_anchor(&effective_anchor)
            .map_err(|error| {
                format!("failed to bind restore anchor on activated storage: {error:?}")
            })?;
    }

    println!(
        "authoritative restore applied: purged={purged} namespaces={namespace_count} targets={target_count} anchor={}",
        external_anchor.anchor_id
    );

    Ok(())
}

struct CandidateCollection {
    candidates: Vec<ContextCandidate>,
    commit_cursors: Vec<u64>,
    raw_hits: usize,
    distinct_memories: usize,
    scope_rejected: usize,
    /// Distinct Memories whose current revision was read; the unit the
    /// `max_versions` budget counts.
    scanned_versions: usize,
    /// Serialized Claim bytes examined; the unit the `max_scan_bytes` budget
    /// counts.
    scanned_bytes: usize,
    /// False when a budget stopped the scan before the commit log ended.
    complete: bool,
    stop_reason: LexicalStopReason,
}

/// Why a bounded lexical scan stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexicalStopReason {
    Exhausted,
    MaxScanBytes,
    MaxVersions,
    MaxCandidates,
    Timeout,
}

/// Partial configuration for the recall parameters.
///
/// Each field is optional because configuration sources are merged
/// independently, one field at a time.
#[derive(Debug, Clone, Default)]
struct LexicalFallbackOverrides {
    recall_limit: Option<usize>,
    max_scan_bytes: Option<usize>,
    max_versions: Option<usize>,
    max_tokens: Option<usize>,
    max_candidates: Option<usize>,
    timeout_ms: Option<u64>,
}

/// Parse a positive integer from a configuration source.
///
/// Parsing errors and zero values are rejected immediately.
fn parse_positive<T>(name: &str, value: &str) -> Result<T, String>
where
    T: FromStr + PartialEq + From<u8>,
    T::Err: std::fmt::Display,
{
    let parsed = value
        .parse::<T>()
        .map_err(|error| format!("invalid NT-05 configuration value {name}={value:?}: {error}"))?;

    if parsed == T::from(0) {
        return Err(format!(
            "NT-05 configuration value {name} must be greater than zero"
        ));
    }

    Ok(parsed)
}

/// Parse the strict key=value configuration format.
///
/// Supported keys: `recall_limit`, `max_scan_bytes`, `max_versions`,
/// `max_tokens`, `max_candidates`, `timeout_ms`. Blank lines and lines starting
/// with '#' are ignored; duplicate and unknown keys are rejected.
fn parse_lexical_fallback_config(
    content: &str,
    source: &str,
) -> Result<LexicalFallbackOverrides, String> {
    let mut result = LexicalFallbackOverrides::default();
    let mut seen = HashSet::new();

    for (index, original_line) in content.lines().enumerate() {
        let line_number = index + 1;
        let line = original_line.trim();

        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("{source}:{line_number}: expected key=value"))?;

        let key = key.trim();
        let value = value.trim();

        if key.is_empty() || value.is_empty() {
            return Err(format!("{source}:{line_number}: empty key or value"));
        }

        if !seen.insert(key.to_owned()) {
            return Err(format!("{source}:{line_number}: duplicate key {key:?}"));
        }

        match key {
            "recall_limit" => {
                result.recall_limit = Some(parse_positive(key, value)?);
            }
            "max_scan_bytes" => {
                result.max_scan_bytes = Some(parse_positive(key, value)?);
            }
            "max_versions" => {
                result.max_versions = Some(parse_positive(key, value)?);
            }
            "max_tokens" => {
                result.max_tokens = Some(parse_positive(key, value)?);
            }
            "max_candidates" => {
                result.max_candidates = Some(parse_positive(key, value)?);
            }
            "timeout_ms" => {
                result.timeout_ms = Some(parse_positive(key, value)?);
            }
            _ => {
                return Err(format!("{source}:{line_number}: unknown NT-05 key {key:?}"));
            }
        }
    }

    Ok(result)
}

/// NT-05 budgets for the production lexical fallback.
///
/// The values are loaded from external configuration sources. Embedded
/// defaults are retained as a bounded fallback.
#[derive(Debug, Clone, Copy)]
struct LexicalFallbackLimits {
    max_scan_bytes: usize,
    max_versions: usize,
    max_tokens: usize,
    max_candidates: usize,
    timeout: Duration,
}

impl Default for LexicalFallbackLimits {
    fn default() -> Self {
        let defaults =
            parse_lexical_fallback_config(NT05_DEFAULTS, "embedded:recall-limits.defaults.conf")
                .unwrap_or_default();

        Self {
            max_scan_bytes: defaults.max_scan_bytes.unwrap_or(512 * 1024),
            max_versions: defaults.max_versions.unwrap_or(128),
            max_tokens: defaults.max_tokens.unwrap_or(32),
            max_candidates: defaults.max_candidates.unwrap_or(128),
            timeout: Duration::from_millis(defaults.timeout_ms.unwrap_or(2_000)),
        }
    }
}

/// Fully resolved recall configuration: the requested result count plus the
/// five NT-05 resource budgets. `recall_limit` stays outside
/// `LexicalFallbackLimits` so the request count and the candidate hard cap are
/// never conflated.
#[derive(Debug, Clone, Copy)]
struct RecallConfiguration {
    recall_limit: usize,
    lexical_limits: LexicalFallbackLimits,
}

impl RecallConfiguration {
    fn validate(&self) -> Result<(), String> {
        if self.recall_limit == 0 {
            return Err("recall_limit must be greater than zero".into());
        }

        self.lexical_limits.validate()
    }
}

fn default_recall_limit() -> usize {
    let defaults =
        parse_lexical_fallback_config(NT05_DEFAULTS, "embedded:recall-limits.defaults.conf")
            .unwrap_or_default();

    defaults.recall_limit.unwrap_or(32)
}

fn apply_lexical_overrides(
    limits: &mut LexicalFallbackLimits,
    overrides: LexicalFallbackOverrides,
) {
    if let Some(value) = overrides.max_scan_bytes {
        limits.max_scan_bytes = value;
    }

    if let Some(value) = overrides.max_versions {
        limits.max_versions = value;
    }

    if let Some(value) = overrides.max_tokens {
        limits.max_tokens = value;
    }

    if let Some(value) = overrides.max_candidates {
        limits.max_candidates = value;
    }

    if let Some(value) = overrides.timeout_ms {
        limits.timeout = Duration::from_millis(value);
    }
}

/// Load an optional environment variable.
///
/// Non-Unicode environment values are treated as configuration errors.
fn read_nt05_env(name: &str) -> Result<Option<String>, String> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(format!(
            "NT-05 environment variable {name} is not valid Unicode"
        )),
    }
}

fn load_recall_environment() -> Result<LexicalFallbackOverrides, String> {
    let mut result = LexicalFallbackOverrides::default();

    macro_rules! read_env {
        ($env_name:literal, $field:ident, $type:ty) => {
            if let Some(value) = read_nt05_env($env_name)? {
                result.$field = Some(parse_positive::<$type>($env_name, &value)?);
            }
        };
    }

    read_env!("BRAIN_RECALL_LIMIT", recall_limit, usize);
    read_env!("BRAIN_RECALL_MAX_SCAN_BYTES", max_scan_bytes, usize);
    read_env!("BRAIN_RECALL_MAX_VERSIONS", max_versions, usize);
    read_env!("BRAIN_RECALL_MAX_TOKENS", max_tokens, usize);
    read_env!("BRAIN_RECALL_MAX_CANDIDATES", max_candidates, usize);
    read_env!("BRAIN_RECALL_TIMEOUT_MS", timeout_ms, u64);

    Ok(result)
}

fn discover_lexical_config(explicit_path: Option<&Path>) -> Result<Option<PathBuf>, String> {
    if let Some(path) = explicit_path {
        if !path.is_file() {
            return Err(format!(
                "explicit NT-05 configuration file does not exist: {}",
                path.display()
            ));
        }

        return Ok(Some(path.to_path_buf()));
    }

    let exe_path = env::current_exe().map_err(|error| {
        format!("cannot determine executable location for NT-05 configuration: {error}")
    })?;

    let exe_dir = exe_path
        .parent()
        .ok_or_else(|| "executable path has no parent directory".to_owned())?;

    let exe_candidate = exe_dir.join(NT05_CONFIG_FILENAME);

    if exe_candidate.try_exists().map_err(|error| {
        format!(
            "cannot inspect NT-05 configuration {}: {error}",
            exe_candidate.display()
        )
    })? {
        return Ok(Some(exe_candidate));
    }

    Ok(None)
}

fn load_recall_configuration(
    explicit_config: Option<&Path>,
    cli_overrides: LexicalFallbackOverrides,
) -> Result<RecallConfiguration, String> {
    // Lowest priority: embedded defaults.
    let mut recall_limit = default_recall_limit();
    let mut lexical_limits = LexicalFallbackLimits::default();

    // Configuration file.
    if let Some(path) = discover_lexical_config(explicit_config)? {
        let content = fs::read_to_string(&path).map_err(|error| {
            format!(
                "cannot read NT-05 configuration {}: {error}",
                path.display()
            )
        })?;

        let overrides = parse_lexical_fallback_config(&content, &path.display().to_string())?;

        if let Some(value) = overrides.recall_limit {
            recall_limit = value;
        }

        apply_lexical_overrides(&mut lexical_limits, overrides);
    }

    // Environment variables override configuration files.
    let env_overrides = load_recall_environment()?;

    if let Some(value) = env_overrides.recall_limit {
        recall_limit = value;
    }

    apply_lexical_overrides(&mut lexical_limits, env_overrides);

    // CLI arguments have the highest priority.
    if let Some(value) = cli_overrides.recall_limit {
        recall_limit = value;
    }

    apply_lexical_overrides(&mut lexical_limits, cli_overrides);

    // All sources converge on the same fail-closed validation.
    let result = RecallConfiguration {
        recall_limit,
        lexical_limits,
    };

    result.validate()?;

    Ok(result)
}

impl LexicalFallbackLimits {
    /// Reject a budget of zero: a zero bound cannot be distinguished from an
    /// accidental "unbounded" fallback, so it fails closed at parse time.
    fn validate(&self) -> Result<(), String> {
        if self.max_scan_bytes == 0 {
            return Err("--recall-max-scan-bytes must be greater than zero".to_owned());
        }

        if self.max_versions == 0 {
            return Err("--recall-max-versions must be greater than zero".to_owned());
        }

        if self.max_tokens == 0 {
            return Err("--recall-max-tokens must be greater than zero".to_owned());
        }

        if self.max_candidates == 0 {
            return Err("--recall-max-candidates must be greater than zero".to_owned());
        }

        if self.timeout.is_zero() {
            return Err("--recall-timeout-ms must be greater than zero".to_owned());
        }

        Ok(())
    }
}

/// Split event payload text into lowercase query tokens for lexical recall.
///
/// Production recall never turns the payload into index syntax: the tokens are
/// compared as plain substrings against the stored revision.
fn recall_tokens_from_text(text: &str) -> Result<Vec<String>, String> {
    let tokens: Vec<String> = text
        .split(|character: char| !character.is_alphanumeric())
        .filter(|term| !term.is_empty())
        .map(|term| term.to_lowercase())
        .collect();

    if tokens.is_empty() {
        return Err("event.payload contains no searchable terms".to_owned());
    }

    Ok(tokens)
}

/// Build one ContextCandidate from the current stored revision.
///
/// A Memory contributes at most one ContextCandidate. The first stored Claim
/// is retained as the entry representation, matching the previous CLI
/// behavior. `trust` is the revision's persisted declaration; `None` means no
/// boundary declared one and projects the same fail-closed taint as the read
/// adapter, never a clean value.
fn candidate_from_revision(
    revision: &MemoryVersion,
    memory_lifecycle: &MemoryLifecycle,
    activation_reason: String,
    trust: Option<memory_domain::ContentTrustState>,
) -> Result<ContextCandidate, String> {
    let claim = revision
        .claims
        .first()
        .ok_or_else(|| "stored revision contains no Claim".to_owned())?;

    let rendered_content =
        serde_json::to_string(claim).map_err(|error| format!("cannot serialize Claim: {error}"))?;

    Ok(ContextCandidate {
        entry_id: claim.claim_id.clone(),
        memory_id: revision.memory_id.clone(),
        memory_version_id: revision.memory_version_id.clone(),
        memory_lifecycle: *memory_lifecycle,
        scope_refs: claim.scope_refs.clone(),
        tier: ContextTier::P0,
        priority: 0,
        activation_reason,
        content_hash: memory_context::content_hash_for(&rendered_content),
        rendered_content,
        source_refs: revision.source_refs.clone(),
        evidence_refs: claim.evidence_refs.clone(),
        epistemic_qualifiers: claim.qualifiers.clone(),
        taint: trust.map_or(
            memory_domain::TaintSet::from_flags(true, true),
            |declared| declared.taint(),
        ),
    })
}

/// Materialize current Memory revisions that match the query lexically, inside
/// the NT-05 budgets.
///
/// Recall walks the canonical commit log through `MemoryStore::list_changes`
/// instead of an FTS5 index: every record is re-read as the *current* revision
/// and filtered in a fixed order — Scope, Lifecycle, D Fence, Epoch. D Fence is
/// enforced by the commit-log query plus the caller's candidate validation;
/// Epoch belongs to the activation gate, the only holder of the authoritative
/// permission epoch.
///
/// Budget exhaustion is not an error: the scan returns a deterministic prefix
/// with `complete == false`, and the caller forwards that as a verified index
/// gap so a truncated scan never masquerades as complete. Authority drift is
/// different and is not handled here: the caller revalidates the authority
/// snapshot and fails closed.
///
/// ponytail: still a log walk. Ceiling: cost grows with distinct Memories until
/// a budget fires. Upgrade: a maintained lexical index behind the same checks.
fn collect_lexical_candidates(
    store: MemoryStore<SqliteMemoryStorage>,
    identity: &ContextIdentity,
    tokens: &[String],
    limit: usize,
    limits: &LexicalFallbackLimits,
) -> Result<(MemoryStore<SqliteMemoryStorage>, CandidateCollection), String> {
    let deadline = Instant::now() + limits.timeout;
    collect_lexical_candidates_until(store, identity, tokens, limit, limits, deadline)
}

/// Internal deadline-injectable implementation. Production callers use
/// `collect_lexical_candidates`; tests pass an already-expired deadline to
/// prove timeout behavior without depending on scheduler timing.
fn collect_lexical_candidates_until(
    store: MemoryStore<SqliteMemoryStorage>,
    identity: &ContextIdentity,
    tokens: &[String],
    limit: usize,
    limits: &LexicalFallbackLimits,
    deadline: Instant,
) -> Result<(MemoryStore<SqliteMemoryStorage>, CandidateCollection), String> {
    limits.validate()?;

    if tokens.is_empty() {
        return Err("candidate query must not be empty".to_owned());
    }

    // Query complexity is an input property, not a resource budget: dropping
    // terms would silently change the question being asked.
    if tokens.len() > limits.max_tokens {
        return Err(format!(
            "lexical query exceeds max tokens: {} > {}",
            tokens.len(),
            limits.max_tokens
        ));
    }

    if limit == 0 {
        return Err("candidate limit must be greater than zero".to_owned());
    }

    let effective_limit = limit.min(limits.max_candidates);
    let mut after = None;
    let mut raw_hits = 0usize;
    let mut scope_rejected = 0usize;
    let mut scanned_versions = 0usize;
    let mut scanned_bytes = 0usize;
    // Every Memory the scan has already paid for. Historical revisions of the
    // same Memory are free, so the budget counts Memories, not commit rows.
    let mut scanned_memories = HashSet::new();
    // One candidate per Memory, even if several commit rows carry its current
    // version.
    let mut matched_memories = HashSet::new();
    // (matched token count, commit sequence, memory id, candidate)
    let mut matched: Vec<(usize, u64, String, ContextCandidate)> = Vec::new();
    let mut stop_reason = LexicalStopReason::Exhausted;

    'scan: loop {
        // Cooperative deadline: checked between pages and between records. It
        // cannot interrupt a blocking SQLite call.
        if Instant::now() >= deadline {
            stop_reason = LexicalStopReason::Timeout;
            break;
        }

        let remaining_versions = limits.max_versions.saturating_sub(scanned_versions);

        if remaining_versions == 0 {
            stop_reason = LexicalStopReason::MaxVersions;
            break;
        }

        let page = store
            .list_changes(
                after,
                &identity.scope_refs,
                remaining_versions.min(effective_limit.max(1)),
            )
            .map_err(|error| format!("list_changes failed: {error:?}"))?;

        if page.records.is_empty() {
            break;
        }

        for record in &page.records {
            if Instant::now() >= deadline {
                stop_reason = LexicalStopReason::Timeout;
                break 'scan;
            }

            let memory_id = record.memory_id.clone();

            // The budget counts distinct Memories. Historical commit rows of an
            // already-counted Memory are free, but they must still be walked:
            // only the row whose version equals the *current* revision may
            // become a candidate, and that row is usually the newest one.
            if !scanned_memories.contains(memory_id.as_str()) {
                if scanned_versions >= limits.max_versions {
                    stop_reason = LexicalStopReason::MaxVersions;
                    break 'scan;
                }

                scanned_versions += 1;
                scanned_memories.insert(memory_id.as_str().to_owned());
            }

            let memory = store
                .read_memory(&memory_id, &identity.scope_refs)
                .map_err(|error| format!("read_memory failed: {error:?}"))?;

            let Some(memory) = memory else {
                continue;
            };

            // Scope first: the commit log filters by intersection, but context
            // construction requires full containment, so the stronger rule runs
            // before any lifecycle or content work.
            if !scope_set_contains_all(&memory.scope_refs, &identity.scope_refs) {
                scope_rejected += 1;
                continue;
            }

            if memory.lifecycle_state() != MemoryLifecycle::Active
                && memory.lifecycle_state() != MemoryLifecycle::Consolidated
            {
                continue;
            }

            let current = store
                .read_current(&memory_id, &identity.scope_refs)
                .map_err(|error| format!("read_current failed: {error:?}"))?;

            let Some(current) = current else {
                continue;
            };

            // Commit-log rows are history. Only the exact current version may
            // be materialized, so an old version can never re-enter recall.
            if current.memory_version_id.as_str() != record.version_id.as_str() {
                continue;
            }

            // Byte budget is charged against the serialized Claims before the
            // lowercased copy is allocated.
            let serialized = serde_json::to_vec(&current.claims)
                .map_err(|error| format!("cannot serialize Claims: {error}"))?;
            let next_bytes = scanned_bytes
                .checked_add(serialized.len())
                .ok_or_else(|| "lexical scan byte counter overflow".to_owned())?;

            if next_bytes > limits.max_scan_bytes {
                stop_reason = LexicalStopReason::MaxScanBytes;
                break 'scan;
            }

            scanned_bytes = next_bytes;

            let searchable = String::from_utf8_lossy(&serialized).to_lowercase();

            let matched_tokens = tokens
                .iter()
                .filter(|token| searchable.contains(token.as_str()))
                .count();

            if matched_tokens == 0 {
                continue;
            }

            raw_hits += 1;

            let Some(claim) = current.claims.first() else {
                continue;
            };

            if !scope_set_contains_all(&claim.scope_refs, &identity.scope_refs) {
                scope_rejected += 1;
                continue;
            }

            if !matched_memories.insert(memory_id.as_str().to_owned()) {
                continue;
            }

            let trust = store
                .read_content_trust(&memory_id, &current.memory_version_id, &identity.scope_refs)
                .map_err(|error| format!("read_content_trust failed: {error:?}"))?;

            let candidate = candidate_from_revision(
                &current,
                &memory.lifecycle_state(),
                format!("lexical recall matched {matched_tokens} query term(s)"),
                trust,
            )?;

            matched.push((
                matched_tokens,
                record.commit_sequence.0,
                memory_id.as_str().to_owned(),
                candidate,
            ));

            if matched.len() >= effective_limit {
                stop_reason = LexicalStopReason::MaxCandidates;
                break 'scan;
            }
        }

        match page.next_cursor {
            Some(next) => {
                // A cursor that does not advance would scan forever; fail
                // closed instead of silently truncating the recall set.
                if after.is_some_and(|previous| next <= previous) {
                    return Err("list_changes cursor did not advance".to_owned());
                }
                after = Some(next);
            }
            None => break,
        }
    }

    let complete = stop_reason == LexicalStopReason::Exhausted;
    let distinct_memories = matched.len();

    // Deterministic order: match score desc, commit sequence desc, memory id
    // asc as the final stable tie-breaker.
    matched.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| right.1.cmp(&left.1))
            .then_with(|| left.2.cmp(&right.2))
    });

    let selected: Vec<(u64, ContextCandidate)> = matched
        .into_iter()
        .take(effective_limit)
        .map(|(_, commit_sequence, _, candidate)| (commit_sequence, candidate))
        .collect();
    let commit_cursors = selected
        .iter()
        .map(|(commit_sequence, _)| *commit_sequence)
        .collect();
    let candidates = selected
        .into_iter()
        .map(|(_, candidate)| candidate)
        .collect();

    Ok((
        store,
        CandidateCollection {
            candidates,
            commit_cursors,
            raw_hits,
            distinct_memories,
            scope_rejected,
            scanned_versions,
            scanned_bytes,
            complete,
            stop_reason,
        },
    ))
}

/// Produces bare SHA-256 hex for non-content_hash digests such as payload_digest
/// and content_digest. Context entry content_hash values use memory_context::content_hash_for.
fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Authority values read from the authoritative Forget Fence projection.
struct CliAuthoritySnapshot {
    active_forget_fence_cursor: u64,
    required_commit_cursor: u64,
    required_permission_epoch: u64,
    fenced_memory_ids: BTreeSet<String>,
    authority_verified: bool,
}

/// Authority snapshot captured before any production candidate collection.
struct AuthoritySnapshot {
    active_forget_fence_cursor: u64,
    required_commit_cursor: u64,
    required_permission_epoch: u64,
    fenced_namespaces: BTreeSet<String>,
    verified: bool,
}

/// Candidate-level fence result, produced only after collection.
struct CandidateFenceValidation {
    fenced_memory_ids: BTreeSet<String>,
    verified: bool,
}

/// Read the authoritative watermarks and namespace fences before retrieval.
///
/// `SqliteMemoryStorage` holds the canonical Memory/Version target fences and
/// their D/I watermarks; `AuthoritativeForgetFence` holds the EventStore
/// namespace projections. Both must open and every read must succeed, so an
/// unreadable authority never degrades into an unfenced (permissive) answer.
fn read_authority_snapshot(
    storage_database_path: &Path,
    event_database_path: &Path,
    identity: &ContextIdentity,
) -> Result<AuthoritySnapshot, String> {
    // Read all SQLite authority watermarks and commit cursors from a single
    // read-only WAL snapshot via `verified_read_authority::SqliteAuthorityAdapters`
    // so concurrent writers cannot produce torn reads across tables and readers
    // never mutate the database.
    let adapters =
        verified_read_authority::SqliteAuthorityAdapters::open_read_only(storage_database_path)
            .map_err(|error| {
                format!("cannot open authoritative memory storage read-only: {error:?}")
            })?;
    let consistent = adapters
        .read_consistent_watermarks()
        .map_err(|error| format!("cannot read consistent SQLite authority snapshot: {error:?}"))?;

    let fence_store = AuthoritativeForgetFence::open(event_database_path)
        .map_err(|error| format!("cannot open authoritative Forget Fence: {error}"))?;

    let mut active_forget_fence_cursor = consistent.max_d_fence_generation;
    let mut required_commit_cursor = consistent.max_target_commit_cursor;
    let mut required_permission_epoch = consistent.max_i_permission_epoch;
    let mut fenced_namespaces = BTreeSet::new();

    for scope in &identity.scope_refs {
        let namespace_key = scope.namespace_key.as_str();

        let namespace_fenced = fence_store
            .is_namespace_fenced(namespace_key)
            .map_err(|error| {
                format!(
                    "cannot check namespace Forget Fence {}: {error}",
                    namespace_key
                )
            })?;

        let projection = fence_store.projection_for(namespace_key).map_err(|error| {
            format!(
                "cannot read authoritative projection {}: {error}",
                namespace_key
            )
        })?;

        if let Some(projection) = projection {
            if projection.issuer != D_AUTHORITY_ISSUER {
                return Err(format!(
                    "namespace {} has a non-D-authoritative Forget Fence projection",
                    namespace_key
                ));
            }

            active_forget_fence_cursor =
                active_forget_fence_cursor.max(projection.d_fence_generation);
            required_commit_cursor = required_commit_cursor.max(projection.d_commit_cursor);
            required_permission_epoch =
                required_permission_epoch.max(projection.i_permission_epoch);
        } else if namespace_fenced {
            return Err(format!(
                "namespace {} reports a Forget Fence but has no readable projection",
                namespace_key
            ));
        }

        if namespace_fenced {
            fenced_namespaces.insert(namespace_key.to_owned());
        }
    }

    Ok(AuthoritySnapshot {
        active_forget_fence_cursor,
        required_commit_cursor,
        required_permission_epoch,
        fenced_namespaces,
        verified: true,
    })
}

/// Validate the Memory and Version target fences of already-collected candidates.
///
/// This runs after collection because the fence queries are keyed by candidate
/// ids. Any read failure aborts the whole recall; a partial success is never
/// treated as "not fenced".
fn validate_candidate_fences(
    storage_database_path: &Path,
    event_database_path: &Path,
    candidates: &[ContextCandidate],
) -> Result<CandidateFenceValidation, String> {
    let storage = SqliteMemoryStorage::open_read_only(storage_database_path).map_err(|error| {
        format!("cannot open authoritative memory storage read-only: {error:?}")
    })?;

    let fence_store = AuthoritativeForgetFence::open(event_database_path)
        .map_err(|error| format!("cannot open authoritative Forget Fence: {error}"))?;

    // Evaluate all storage target fence checks inside a single WAL read
    // snapshot so concurrent forgets cannot tear across candidates.
    let fenced_memory_ids = storage
        .with_read_snapshot(|snapshot_storage| -> Result<BTreeSet<String>, String> {
            let mut fenced = BTreeSet::new();

            for candidate in candidates {
                let storage_memory_fenced = snapshot_storage
                    .is_canonical_target_fenced(
                        StorageCanonicalFenceTargetKind::Memory,
                        candidate.memory_id.as_str(),
                    )
                    .map_err(|error| {
                        format!(
                            "cannot check storage Memory target fence {}: {error:?}",
                            candidate.memory_id.as_str()
                        )
                    })?;

                let storage_version_fenced = snapshot_storage
                    .is_canonical_target_fenced(
                        StorageCanonicalFenceTargetKind::Version,
                        candidate.memory_version_id.as_str(),
                    )
                    .map_err(|error| {
                        format!(
                            "cannot check storage Version target fence {}: {error:?}",
                            candidate.memory_version_id.as_str()
                        )
                    })?;

                let event_memory_fenced = fence_store
                    .is_target_fenced(
                        CanonicalFenceTargetKind::Memory,
                        candidate.memory_id.as_str(),
                    )
                    .map_err(|error| {
                        format!(
                            "cannot check EventStore Memory target fence {}: {error}",
                            candidate.memory_id.as_str()
                        )
                    })?;

                let event_version_fenced = fence_store
                    .is_target_fenced(
                        CanonicalFenceTargetKind::Version,
                        candidate.memory_version_id.as_str(),
                    )
                    .map_err(|error| {
                        format!(
                            "cannot check EventStore Version target fence {}: {error}",
                            candidate.memory_version_id.as_str()
                        )
                    })?;

                if storage_memory_fenced
                    || storage_version_fenced
                    || event_memory_fenced
                    || event_version_fenced
                {
                    fenced.insert(candidate.memory_id.as_str().to_owned());
                }
            }

            Ok(fenced)
        })
        .map_err(|error| format!("cannot start WAL snapshot for fence validation: {error:?}"))??;

    Ok(CandidateFenceValidation {
        fenced_memory_ids,
        verified: true,
    })
}

/// Combine the pre-search snapshot with the post-search target validation.
///
/// `authority_verified` is set only here: it means both halves succeeded, not
/// that the snapshot alone authorized the read.
fn merge_authority_snapshot(
    snapshot: AuthoritySnapshot,
    validation: CandidateFenceValidation,
    candidates: &[ContextCandidate],
) -> CliAuthoritySnapshot {
    let mut fenced_memory_ids = validation.fenced_memory_ids;

    for candidate in candidates {
        if candidate.scope_refs.iter().any(|scope| {
            snapshot
                .fenced_namespaces
                .contains(scope.namespace_key.as_str())
        }) {
            fenced_memory_ids.insert(candidate.memory_id.as_str().to_owned());
        }
    }

    CliAuthoritySnapshot {
        active_forget_fence_cursor: snapshot.active_forget_fence_cursor,
        required_commit_cursor: snapshot.required_commit_cursor,
        required_permission_epoch: snapshot.required_permission_epoch,
        fenced_memory_ids,
        authority_verified: snapshot.verified && validation.verified,
    }
}

fn cleanup_compile_artifacts(
    output_path: &Path,
    sidecar_path: &Path,
    primary_error: String,
) -> String {
    let mut audit_name = std::ffi::OsString::from(output_path);
    audit_name.push(".activation-audit.jsonl");
    let audit_path = PathBuf::from(audit_name);

    let mut samples_name = std::ffi::OsString::from(output_path);
    samples_name.push(".candidate-samples.jsonl");
    let samples_path = PathBuf::from(samples_name);

    let mut failures = Vec::new();
    for path in [
        output_path,
        sidecar_path,
        audit_path.as_path(),
        samples_path.as_path(),
    ] {
        if let Err(error) = fs::remove_file(path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                failures.push(format!("{}: {error}", path.display()));
            }
        }
    }
    if failures.is_empty() {
        primary_error
    } else {
        format!(
            "{primary_error}; compile artifact cleanup failed: {}",
            failures.join("; ")
        )
    }
}

/// Writes `bytes` atomically to `path` using a same-directory 0600 temporary
/// file, `sync_all()`, atomic `rename`, and parent-directory `fsync`.
fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_else(|| std::borrow::Cow::Borrowed("artifact"));
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(".tmp-{file_name}-{}-{seq}", std::process::id()));

    let write_result = (|| -> Result<(), String> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp_path).map_err(|error| {
            format!(
                "cannot create temporary artifact {}: {error}",
                temp_path.display()
            )
        })?;
        file.write_all(bytes).map_err(|error| {
            format!(
                "cannot write temporary artifact {}: {error}",
                temp_path.display()
            )
        })?;
        file.sync_all().map_err(|error| {
            format!(
                "cannot fsync temporary artifact {}: {error}",
                temp_path.display()
            )
        })?;
        drop(file);
        fs::rename(&temp_path, path).map_err(|error| {
            format!(
                "cannot atomically rename {} -> {}: {error}",
                temp_path.display(),
                path.display()
            )
        })?;
        sync_parent_dir(parent)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_result
}

/// Appends JSONL lines atomically via temp file + fsync + rename + dir fsync
/// so a crash mid-write never leaves truncated JSONL records.
fn atomic_append_jsonl(path: &Path, lines: &[String]) -> Result<(), String> {
    let mut combined = match fs::read(path) {
        Ok(existing) => existing,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(format!(
                "cannot read existing JSONL file {}: {error}",
                path.display()
            ));
        }
    };
    if !combined.is_empty() && !combined.ends_with(b"\n") {
        combined.push(b'\n');
    }
    for line in lines {
        combined.extend_from_slice(line.as_bytes());
        combined.push(b'\n');
    }
    atomic_write_file(path, &combined)
}

fn sync_parent_dir(parent: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let dir = fs::File::open(parent).map_err(|error| {
            format!(
                "cannot open parent directory {} for fsync: {error}",
                parent.display()
            )
        })?;
        dir.sync_all().map_err(|error| {
            format!(
                "cannot fsync parent directory {}: {error}",
                parent.display()
            )
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
    }
    Ok(())
}

/// Reads a secret/canary file while rejecting symlinks and non-0600 permissions
/// on Unix so sensitive values are neither leaked via argv nor world-readable.
///
/// Validates `lstat` before open and re-verifies the opened file descriptor's
/// `fstat` `(dev, ino, mode, is_file)` before reading from that exact handle
/// so a concurrent symlink/permission swap cannot bypass validation (TOCTOU).
fn read_restricted_secret_file(path: &Path, flag: &str) -> Result<String, String> {
    let lstat_meta = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot stat {flag} {}: {error}", path.display()))?;
    if lstat_meta.file_type().is_symlink() {
        return Err(format!("{flag} must not be a symlink: {}", path.display()));
    }
    if !lstat_meta.is_file() {
        return Err(format!("{flag} must be a regular file: {}", path.display()));
    }
    let mut file = fs::File::open(path)
        .map_err(|error| format!("cannot open {flag} {}: {error}", path.display()))?;
    let fd_meta = file
        .metadata()
        .map_err(|error| format!("cannot fstat {flag} {}: {error}", path.display()))?;
    if !fd_meta.is_file() {
        return Err(format!("{flag} must be a regular file: {}", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fd_meta.dev() != lstat_meta.dev() || fd_meta.ino() != lstat_meta.ino() {
            return Err(format!(
                "{flag} {} changed concurrently during open (TOCTOU rejected)",
                path.display()
            ));
        }
        let mode = fd_meta.mode() & 0o777;
        if mode != 0o600 {
            return Err(format!(
                "{flag} {} must have 0600 permissions, got {:04o}",
                path.display(),
                mode
            ));
        }
    }
    let mut content = String::new();
    std::io::Read::read_to_string(&mut file, &mut content)
        .map_err(|error| format!("cannot read {flag} {}: {error}", path.display()))?;
    Ok(content.trim_end_matches(['\r', '\n']).to_owned())
}

fn revalidate_cli_authority_snapshot(
    storage_database_path: &Path,
    event_database_path: &Path,
    identity: &ContextIdentity,
    candidates: &[ContextCandidate],
    original: &CliAuthoritySnapshot,
    retained_memory_ids: &BTreeSet<String>,
) -> Result<(), String> {
    let snapshot = read_authority_snapshot(storage_database_path, event_database_path, identity)?;
    let validation =
        validate_candidate_fences(storage_database_path, event_database_path, candidates)?;
    let recheck = merge_authority_snapshot(snapshot, validation, candidates);

    if recheck.active_forget_fence_cursor != original.active_forget_fence_cursor
        || recheck.required_commit_cursor != original.required_commit_cursor
        || recheck.required_permission_epoch != original.required_permission_epoch
        || retained_memory_ids
            .iter()
            .any(|id| recheck.fenced_memory_ids.contains(id))
    {
        return Err(
            "authority changed or a retained Memory became fenced; refusing output/delivery".into(),
        );
    }

    Ok(())
}

/// Apply the deterministic activation policy to lexically collected candidates.
///
/// Identity scopes are the sole source of required authorization scopes.
/// Candidate metadata may narrow a candidate to an identity scope, but may
/// never introduce or replace the identity's authorization requirements.
#[cfg(test)]
fn gate_candidates_with_activation_policy(
    candidates: &[ContextCandidate],
    identity: &ContextIdentity,
    authority: &CliAuthoritySnapshot,
    verified_index_gap_state: memory_runtime::verified_read::GapState,
) -> Result<(Vec<ContextCandidate>, Vec<ActivationAuditRecord>), String> {
    gate_candidates_with_activation_policy_and_cursors(
        candidates,
        None,
        identity,
        authority,
        verified_index_gap_state,
    )
}

fn gate_candidates_with_activation_policy_and_cursors(
    candidates: &[ContextCandidate],
    candidate_commit_cursors: Option<&[u64]>,
    identity: &ContextIdentity,
    authority: &CliAuthoritySnapshot,
    verified_index_gap_state: memory_runtime::verified_read::GapState,
) -> Result<(Vec<ContextCandidate>, Vec<ActivationAuditRecord>), String> {
    if identity.scope_refs.is_empty() {
        return Err("activation policy requires at least one identity scope".to_owned());
    }

    if let Some(cursors) = candidate_commit_cursors {
        if cursors.len() != candidates.len() {
            return Err(format!(
                "candidate commit cursor count {} does not match candidate count {}",
                cursors.len(),
                candidates.len()
            ));
        }
    }

    let required_scopes: BTreeSet<String> = identity
        .scope_refs
        .iter()
        .map(|scope| scope.scope_id.as_str().to_owned())
        .collect();

    let now_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock is before Unix epoch: {error}"))?
        .as_secs();

    let engine = ActivationPolicyEngine::new(ActivationPolicyConfig {
        policy_id: "brain-cli-activation-gate".to_owned(),
        policy_version: "1".to_owned(),
        recommend_now_threshold_milli: 700,
        defer_threshold_milli: 400,
        max_risk_for_auto_inject_milli: 700,
        remaining_token_budget: CLI_ACTIVATION_TOKEN_BUDGET,
    })
    .map_err(|error| format!("invalid activation policy configuration: {error:?}"))?;

    // Proving an empty store requires a D-issued signing channel. That channel
    // is currently unavailable to the CLI, so treating zero watermarks as
    // proof of an empty store is unsafe. This remains a Phase 2 gap.
    let commit_cursor_authority = if authority.required_commit_cursor > 0 {
        CommitCursorAuthority::RequirePositive
    } else if let Some(snapshot_cursor) = candidate_commit_cursors
        .and_then(|cursors| cursors.iter().copied().max())
        .filter(|cursor| *cursor > 0)
    {
        CommitCursorAuthority::RequireCommittedWithinSnapshot {
            snapshot_cursor: CanonicalCommitCursor::new(snapshot_cursor),
        }
    } else {
        CommitCursorAuthority::RequirePositive
    };
    let gate = ActivationGateContext::new(
        required_scopes,
        PermissionEpoch::new(authority.required_permission_epoch),
        CanonicalCommitCursor::new(authority.required_commit_cursor),
        commit_cursor_authority,
        ForgetFenceCursor::new(authority.active_forget_fence_cursor),
        authority.fenced_memory_ids.clone(),
        verified_index_gap_state,
        authority.authority_verified,
        now_unix_secs,
    );

    let activation_candidates: Vec<ActivationCandidate> = candidates
        .iter()
        .enumerate()
        .map(|(index, candidate)| {
            if !scope_set_contains_all(&identity.scope_refs, &candidate.scope_refs) {
                return Err(format!(
                    "candidate {} contains a scope outside identity authorization",
                    candidate.memory_id.as_str()
                ));
            }

            let candidate_scope_id = candidate
                .scope_refs
                .iter()
                .find(|candidate_scope| {
                    identity.scope_refs.iter().any(|identity_scope| {
                        identity_scope.scope_id.as_str() == candidate_scope.scope_id.as_str()
                    })
                })
                .map(|scope| scope.scope_id.as_str().to_owned())
                .ok_or_else(|| {
                    format!(
                        "candidate {} has no scope matching identity scopes",
                        candidate.memory_id.as_str()
                    )
                })?;

            let lifecycle_eligible = candidate.memory_lifecycle == MemoryLifecycle::Active
                || candidate.memory_lifecycle == MemoryLifecycle::Consolidated;

            let has_unresolved_conflict = candidate.epistemic_qualifiers.iter().any(|q| {
                q.eq_ignore_ascii_case("disputed") || q.eq_ignore_ascii_case("conflicting")
            });
            let requires_explicit_recall = candidate.evidence_refs.is_empty();

            let features = ActivationFeatures {
                semantic_relevance_milli: 800,
                entity_match_milli: if candidate.rendered_content.trim().is_empty() {
                    0
                } else {
                    750
                },
                temporal_relevance_milli: 700,
                decision_impact_milli: 750,
                risk_sensitivity_milli: if has_unresolved_conflict {
                    350
                } else if requires_explicit_recall {
                    500
                } else {
                    100
                },
                confidence_milli: if has_unresolved_conflict {
                    650
                } else if requires_explicit_recall {
                    400
                } else {
                    850
                },
                source_trust_milli: if requires_explicit_recall { 350 } else { 850 },
                evidence_balance: if has_unresolved_conflict {
                    200
                } else if candidate.evidence_refs.is_empty() {
                    -200
                } else {
                    (candidate.evidence_refs.len().min(3) as i32) * 300
                },
                estimated_tokens: candidate.rendered_content.len().max(1),
                already_in_context: false,
                has_unresolved_conflict,
                lifecycle_eligible,
                requires_explicit_recall,
            };

            Ok(ActivationCandidate {
                memory_id: candidate.memory_id.as_str().to_owned(),
                version_id: candidate.memory_version_id.as_str().to_owned(),
                scope_id: candidate_scope_id,
                // Production collection supplies the candidate's persisted
                // commit sequence. This value is candidate metadata, not a
                // synthesized authority frontier.
                // Existing direct adapter tests omit it and exercise fail-closed
                // behavior with an unknown zero cursor.
                canonical_cursor: CanonicalCommitCursor::new(
                    candidate_commit_cursors.map_or(0, |cursors| cursors[index]),
                ),
                // Fence proof is synthesized from the batch-wide authoritative
                // fence cursor so that require_candidate_fence_proof can stay
                // mandatory; per-candidate historical fence cursors remain OPEN.
                forget_fence_cursor: Some(ForgetFenceCursor::new(
                    authority.active_forget_fence_cursor,
                )),
                permission_epoch: PermissionEpoch::new(0),
                conflict_set_id: None,
                evaluated_at_unix_secs: now_unix_secs,
                expires_at_unix_secs: None,
                features,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    let decisions = engine.evaluate_batch(&activation_candidates, &gate);
    let mut retained_candidates = Vec::new();
    let mut audit_records = Vec::with_capacity(decisions.len());

    for (candidate, decision) in candidates.iter().zip(decisions) {
        audit_records.push(decision.to_audit_record());

        if decision.outcome == ActivationOutcome::RecommendNow {
            let mut retained = candidate.clone();
            if let Some(warning) = decision.conflict_warning {
                if !retained.epistemic_qualifiers.contains(&warning) {
                    retained.epistemic_qualifiers.push(warning);
                }
            }
            retained_candidates.push(retained);
        }
    }

    Ok((retained_candidates, audit_records))
}

/// Persist activation audit records as append-only structured JSONL.
fn persist_activation_audit(
    audit_path: &Path,
    records: &[ActivationAuditRecord],
) -> Result<(), String> {
    let mut serialized = Vec::with_capacity(records.len());
    for record in records {
        let row = serde_json::json!({
            "policy_id": record.policy_id,
            "policy_version": record.policy_version,
            "memory_id": record.memory_id,
            "version_id": record.version_id,
            "outcome": format!("{:?}", record.outcome),
            "reason_codes": record.reason_codes
                .iter()
                .map(|reason| format!("{reason:?}"))
                .collect::<Vec<_>>(),
            "score_milli": record.score_milli,
            "conflict_warning": record.conflict_warning,
            "estimated_tokens": record.estimated_tokens,
            "permission_epoch": record.permission_epoch.value(),
            "forget_fence_cursor": record.forget_fence_cursor.map(|cursor| cursor.value()),
            "evaluated_at_unix_secs": record.evaluated_at_unix_secs,
        });

        serialized.push(
            serde_json::to_string(&row)
                .map_err(|error| format!("cannot serialize activation audit: {error}"))?,
        );
    }

    atomic_append_jsonl(audit_path, &serialized).map_err(|error| {
        format!(
            "cannot write activation audit {}: {error}",
            audit_path.display()
        )
    })
}

fn usage() -> String {
    concat!(
        "usage: brain compile --input <event.json> --out <context.json> [--verbose]\n",
        "\n",
        "Commands:\n",
        "  compile\n",
        "      Compile an input event into a context.\n",
        "  forget\n",
        "      Execute a forget operation.\n",
        "  forget-authoritative\n",
        "      Execute an authoritative forget operation.\n",
        "  forget-t2\n",
        "      Finish the physical reclaim T1 deferred for an already-fenced memory.\n",
        "  restore-authoritative\n",
        "      Execute an authoritative restore operation.\n",
        "\n",
        "usage: brain forget --store <memory.sqlite> --scope <scope.json> ",
        "--forget <memory_id> --forget-reason <digest> --principal <id> ",
        "--tenant <id> --nonce <nonce>\n",
        "       The grant (memory:forget or memory:forget:<memory_id>) is re-read\n",
        "       inside the same write transaction as the T1 kernel.\n",
        "usage: brain forget-authoritative --store <memory.sqlite> --scope <scope.json> ",
        "--forget <memory_id> [--forget-version <version_id>] --forget-reason <digest>\n",
        "       U-05 §3.1: operator-supplied D authority values are rejected; a D signing\n",
        "       channel is required.\n",
        "usage: brain forget-t2 --store <memory.sqlite> --forget <memory_id> ",
        "--canary <text> [--retry-attempts N] ",
        "[--retry-initial-backoff-ms N] [--retry-max-backoff-ms N]\n",
        "       Prints the fence/documents/canary/cleanup verdict and exits non-zero\n",
        "       while the cleanup task is still pending.\n",
        "       On restart, rerun the command with the same store, memory ID, and canary.\n",
        "       Retry attempts include the initial attempt; backoff is exponential and capped.\n",
        "usage: brain restore-authoritative --fence <fence.sqlite> --backup <path> ",
        "--live <path> --anchor <anchor.json> --anchor-key-file <key.hex> ",
        "[--require-target <Memory|Version>:<id>:<namespace>]... ",
        "[--require-namespace <namespace>]...\n",
        "\n",
        "Compile options:\n",
        "  --input PATH\n",
        "      Input event JSON file.\n",
        "  --out PATH\n",
        "      Output context JSON file.\n",
        "  --store PATH\n",
        "      Memory store location.\n",
        "  --event-store PATH\n",
        "      Event store location.\n",
        "      Without it both adapters share one temporary brain.sqlite,\n",
        "      which is removed on exit.\n",
        "  --delivery-root PATH\n",
        "      Delivery root directory.\n",
        "  --verbose\n",
        "      Enable verbose output.\n",
        "  --canonical-commit\n",
        "      Enable canonical commit behavior.\n",
        "\n",
        "Recall options:\n",
        "  --recall-limit N\n",
        "      Requested recall result count.\n",
        "      This is independent of the candidate hard limit.\n",
        "      Default: see recall-limits.defaults.conf.\n",
        "  --recall-max-scan-bytes N\n",
        "      Maximum serialized claim scan bytes.\n",
        "  --recall-max-versions N\n",
        "      Maximum scanned versions.\n",
        "  --recall-max-tokens N\n",
        "      Maximum query tokens.\n",
        "  --recall-max-candidates N\n",
        "      Hard upper bound on lexical fallback candidates.\n",
        "      Independent of --recall-limit.\n",
        "  --recall-timeout-ms N\n",
        "      Maximum lexical fallback execution time in milliseconds.\n",
        "\n",
        "Configuration:\n",
        "  --config PATH\n",
        "      Explicit recall limits configuration file.\n",
        "      Default values: recall-limits.defaults.conf.\n",
        "\n",
        "Configuration precedence:\n",
        "  CLI > environment variables > configuration file > embedded defaults.\n",
        "\n",
        "Environment variables:\n",
        "  BRAIN_RECALL_LIMIT\n",
        "  BRAIN_RECALL_MAX_SCAN_BYTES\n",
        "  BRAIN_RECALL_MAX_VERSIONS\n",
        "  BRAIN_RECALL_MAX_TOKENS\n",
        "  BRAIN_RECALL_MAX_CANDIDATES\n",
        "  BRAIN_RECALL_TIMEOUT_MS\n",
        "\n",
        "All recall limits must be positive integers.\n",
        "Zero values and invalid configuration are rejected.\n",
        "Production recall uses bounded lexical fallback.\n",
        "FTS5 is not a production result source.\n",
    )
    .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_context::{select_within_budget, SelectionDropReason};
    use memory_domain::{EpistemicStatus, ScopeKind};

    fn test_id(value: &str) -> OpaqueId {
        OpaqueId::new(value).unwrap()
    }

    fn test_scope(name: &str) -> ScopeRef {
        ScopeRef {
            scope_id: test_id(&format!("scope-{name}")),
            scope_kind: ScopeKind::User,
            namespace_key: format!("user:{name}"),
        }
    }

    fn test_identity(scopes: Vec<ScopeRef>) -> ContextIdentity {
        ContextIdentity {
            context_id: test_id("context-test"),
            scope_refs: scopes,
            agent_id: test_id("agent-test"),
            agent_instance_id: test_id("agent-instance-test"),
            session_id: test_id("session-test"),
            task_id: None,
            environment_id: None,
            purpose: "candidate-collection-test".into(),
            schema_version: "1".into(),
        }
    }

    fn activation_test_candidate(scope: &ScopeRef, memory_name: &str) -> ContextCandidate {
        ContextCandidate {
            entry_id: test_id(&format!("entry-{memory_name}")),
            memory_id: test_id(memory_name),
            memory_version_id: test_id(&format!("version-{memory_name}")),
            memory_lifecycle: MemoryLifecycle::Active,
            scope_refs: vec![scope.clone()],
            tier: ContextTier::P0,
            priority: 0,
            activation_reason: "lexical test recall".to_owned(),
            rendered_content: "activation policy test content".to_owned(),
            source_refs: vec![test_id(&format!("source-{memory_name}"))],
            evidence_refs: vec![test_id(&format!("evidence-{memory_name}"))],
            epistemic_qualifiers: vec!["observed".to_owned()],
            content_hash: "test-content-hash".to_owned(),
            taint: memory_domain::TaintSet::clean(),
        }
    }

    fn activation_test_decision(
        candidate: &ContextCandidate,
        commit_cursor: u64,
    ) -> memory_runtime::activation_policy::ActivationDecision {
        let scope_id = candidate.scope_refs[0].scope_id.as_str().to_owned();
        let conflict = candidate
            .epistemic_qualifiers
            .iter()
            .any(|q| q.eq_ignore_ascii_case("disputed") || q.eq_ignore_ascii_case("conflicting"));
        let explicit_recall = candidate.evidence_refs.is_empty();
        let engine = ActivationPolicyEngine::new(ActivationPolicyConfig {
            policy_id: "brain-cli-test".into(),
            policy_version: "1".into(),
            recommend_now_threshold_milli: 700,
            defer_threshold_milli: 400,
            max_risk_for_auto_inject_milli: 700,
            remaining_token_budget: CLI_ACTIVATION_TOKEN_BUDGET,
        })
        .unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let activation = ActivationCandidate {
            memory_id: candidate.memory_id.as_str().to_owned(),
            version_id: candidate.memory_version_id.as_str().to_owned(),
            scope_id: scope_id.clone(),
            canonical_cursor: CanonicalCommitCursor::new(commit_cursor),
            forget_fence_cursor: Some(ForgetFenceCursor::new(20)),
            permission_epoch: PermissionEpoch::new(0),
            conflict_set_id: None,
            evaluated_at_unix_secs: now,
            expires_at_unix_secs: None,
            features: ActivationFeatures {
                semantic_relevance_milli: 800,
                entity_match_milli: if candidate.rendered_content.trim().is_empty() {
                    0
                } else {
                    750
                },
                temporal_relevance_milli: 700,
                decision_impact_milli: 750,
                risk_sensitivity_milli: if conflict {
                    350
                } else if explicit_recall {
                    500
                } else {
                    100
                },
                confidence_milli: if conflict {
                    650
                } else if explicit_recall {
                    400
                } else {
                    850
                },
                source_trust_milli: if explicit_recall { 350 } else { 850 },
                evidence_balance: if conflict {
                    200
                } else if explicit_recall {
                    -200
                } else {
                    candidate.evidence_refs.len().min(3) as i32 * 300
                },
                estimated_tokens: candidate.rendered_content.len().max(1),
                already_in_context: false,
                has_unresolved_conflict: conflict,
                lifecycle_eligible: matches!(
                    candidate.memory_lifecycle,
                    MemoryLifecycle::Active | MemoryLifecycle::Consolidated
                ),
                requires_explicit_recall: explicit_recall,
            },
        };
        let gate = ActivationGateContext::new(
            BTreeSet::from([scope_id]),
            PermissionEpoch::new(0),
            CanonicalCommitCursor::new(commit_cursor),
            CommitCursorAuthority::RequirePositive,
            ForgetFenceCursor::new(20),
            BTreeSet::new(),
            memory_runtime::verified_read::GapState::KnownNoGap,
            true,
            now,
        );
        engine.evaluate_candidate(&activation, &gate)
    }

    /// Persist one genuine Memory and one genuine MemoryVersion through
    /// MemoryStore. Returns the stored version ID and serialized index text.
    fn write_test_memory(
        store: &mut MemoryStore<SqliteMemoryStorage>,
        memory_name: &str,
        entry_name: &str,
        scopes: &[ScopeRef],
        sources: &[&str],
    ) -> (String, String) {
        let memory_id = test_id(memory_name);
        let version_id = test_id(&format!("version-{memory_name}"));

        let memory = Memory::from_parts_unchecked(
            memory_id.clone(),
            "knowledge".into(),
            scopes.to_vec(),
            None,
            MemoryLifecycle::Active,
            "default".into(),
            "normal".into(),
            "2026-12-01T00:00:00Z".into(),
            "2026-12-01T00:00:00Z".into(),
        );

        let claim = Claim {
            claim_id: test_id(entry_name),
            subject_ref: test_id(&format!("subject-{memory_name}")),
            predicate: "contains".into(),
            object_value: format!("needle searchable content {memory_name}"),
            polarity: "affirm".into(),
            epistemic_status: EpistemicStatus::Observed,
            confidence: None,
            temporal_ref: None,
            asserted_at: "2026-12-01T00:00:00Z".into(),
            scope_refs: scopes.to_vec(),
            qualifiers: vec!["observed".into()],
            evidence_refs: vec![test_id(&format!("evidence-{memory_name}"))],
        };

        let revision = MemoryVersion {
            memory_version_id: version_id.clone(),
            memory_id: memory_id.clone(),
            version_number: 1,
            parent_version_id: None,
            created_at: "2026-12-01T00:00:00Z".into(),
            author_kind: "test".into(),
            change_reason: "initial test revision".into(),
            claims: vec![claim],
            entity_refs: Vec::new(),
            relation_refs: Vec::new(),
            source_refs: sources.iter().map(|source| test_id(source)).collect(),
            provenance_refs: Vec::new(),
            content_digest: format!("digest-{memory_name}"),
            schema_version: "1".into(),
        };

        store.create_memory(memory, scopes).unwrap();

        store
            .write_revision(
                RevisionWrite {
                    memory_id: memory_id.clone(),
                    expected_current_version: None,
                    revision,
                    idempotency_key: format!("test:{memory_name}"),
                    request_digest: format!("digest-{memory_name}"),
                },
                scopes,
            )
            .unwrap();

        (
            memory_id.as_str().to_owned(),
            version_id.as_str().to_owned(),
        )
    }

    fn recall_tokens() -> Vec<String> {
        vec!["needle".to_owned()]
    }

    fn read_cli_authority_snapshot(
        storage_database_path: &Path,
        event_database_path: &Path,
        identity: &ContextIdentity,
        candidates: &[ContextCandidate],
    ) -> Result<CliAuthoritySnapshot, String> {
        let snapshot =
            read_authority_snapshot(storage_database_path, event_database_path, identity)?;
        let validation =
            validate_candidate_fences(storage_database_path, event_database_path, candidates)?;
        Ok(merge_authority_snapshot(snapshot, validation, candidates))
    }

    #[test]
    fn cleanup_compile_artifacts_removes_existing_files_and_surfaces_errors() {
        let temp = TemporaryDatabase::new("cleanup-compile-artifacts-test");
        let root = temp.path().with_extension("cleanup-test");
        fs::create_dir_all(&root).unwrap();

        let output = root.join("output.json");
        let sidecar = root.join("sidecar");
        fs::write(&output, b"output").unwrap();
        fs::write(&sidecar, b"sidecar").unwrap();
        assert_eq!(
            cleanup_compile_artifacts(&output, &sidecar, "primary failure".into()),
            "primary failure"
        );
        assert!(!output.exists());
        assert!(!sidecar.exists());

        fs::create_dir(&output).unwrap();
        let child = output.join("non-empty");
        fs::write(&child, b"keep").unwrap();
        fs::write(&sidecar, b"sidecar").unwrap();
        let error = cleanup_compile_artifacts(&output, &sidecar, "primary failure".into());
        assert!(error.contains("primary failure"));
        assert!(error.contains("compile artifact cleanup failed"));
        assert!(error.contains(&output.display().to_string()));
        assert!(child.exists());
        assert!(!sidecar.exists());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn compiler_stage_notice_reports_six_boolean_flags_and_first_blocker() {
        let published_proof = PublicationProof {
            publication_id: Identity("x".into()),
            generation: 1,
            producer_admitted: true,
            dependency_closure_complete: true,
            canonical_commit_confirmed: true,
            storage_prepared_hidden: true,
            publication_participant_admitted: true,
            protected_visibility_authorized: true,
        };
        let published = CompilerStageOutcome {
            disposition: PublicationDisposition::Published,
            proof: published_proof,
        };

        assert_eq!(
            published.notice(),
            "compiler stage published: all six boolean publication flags are true"
        );

        let blocked = CompilerStageOutcome {
            disposition: PublicationDisposition::Blocked,
            proof: PublicationProof {
                publication_id: Identity("x".into()),
                generation: 1,
                producer_admitted: true,
                dependency_closure_complete: true,
                canonical_commit_confirmed: false,
                storage_prepared_hidden: true,
                publication_participant_admitted: true,
                protected_visibility_authorized: true,
            },
        };

        assert!(blocked
            .notice()
            .contains("blocking flag: canonical_commit_confirmed"));
    }
    #[test]
    fn sha256_output_is_stable() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// Five real SQLite-backed Memories must enter build_context.
    ///
    /// This test additionally verifies marginal coverage selection. The first
    /// four entry IDs have only one shared coverage unit. The lexicographically
    /// last entry has two independent units. A simple first-N truncation would
    /// miss those two units; greedy marginal selection must select z-high.
    #[test]
    fn build_context_with_multiple_candidates() {
        let scope = test_scope("multi");
        let identity = test_identity(vec![scope.clone()]);
        let sqlite = SqliteMemoryStorage::in_memory().unwrap();
        let mut store = MemoryStore::new(sqlite);

        write_test_memory(
            &mut store,
            "memory-low-a",
            "a-low-a",
            std::slice::from_ref(&scope),
            &["shared-source"],
        );

        write_test_memory(
            &mut store,
            "memory-low-b",
            "b-low-b",
            std::slice::from_ref(&scope),
            &["shared-source"],
        );

        write_test_memory(
            &mut store,
            "memory-low-c",
            "m-low-c",
            std::slice::from_ref(&scope),
            &["shared-source"],
        );

        write_test_memory(
            &mut store,
            "memory-low-d",
            "n-low-d",
            std::slice::from_ref(&scope),
            &["shared-source"],
        );

        write_test_memory(
            &mut store,
            "memory-high",
            "z-high",
            std::slice::from_ref(&scope),
            &["independent-source-1", "independent-source-2"],
        );

        let (store, collection) = collect_lexical_candidates(
            store,
            &identity,
            &recall_tokens(),
            32,
            &LexicalFallbackLimits::default(),
        )
        .unwrap();

        assert_eq!(collection.raw_hits, 5);
        assert_eq!(collection.distinct_memories, 5);
        assert_eq!(collection.candidates.len(), 5);

        let snapshot = build_context(
            identity.clone(),
            1,
            ContextBudget {
                max_entries: 64,
                max_rendered_bytes: 1_048_576,
            },
            collection.candidates.clone(),
        )
        .unwrap();

        assert_eq!(snapshot.total_entries(), 5);

        let selection = select_within_budget(
            &identity,
            &ContextBudget {
                max_entries: 3,
                max_rendered_bytes: 1_048_576,
            },
            collection.candidates,
        )
        .unwrap();

        assert_eq!(selection.selected.len(), 2);
        assert!(!selection.dropped.is_empty());

        let selected_ids: Vec<&str> = selection
            .selected
            .iter()
            .map(|candidate| candidate.entry_id.as_str())
            .collect();

        // The high-gain candidate must defeat the four earlier entry IDs.
        assert!(selected_ids.contains(&"z-high"));

        // The two independent source units plus the shared source unit.
        // Greedy coverage is 3; simple truncation of the first two low-gain
        // candidates would cover only 1.
        assert_eq!(selection.coverage.total_units, 3);
        assert_eq!(selection.coverage.covered_units, 3);
        assert_eq!(selection.coverage.uncovered_units, 0);

        assert!(selection
            .dropped
            .iter()
            .any(|dropped| dropped.reason == SelectionDropReason::ZeroMarginalGain));

        drop(store);
    }

    /// The actual production collector must return multiple different
    /// SQLite-backed Memories, not repeated Claims from one Memory.
    #[test]
    fn production_candidate_collection_is_not_singleton() {
        let scope = test_scope("production");
        let identity = test_identity(vec![scope.clone()]);
        let sqlite = SqliteMemoryStorage::in_memory().unwrap();
        let mut store = MemoryStore::new(sqlite);

        for index in 0..5 {
            write_test_memory(
                &mut store,
                &format!("production-memory-{index}"),
                &format!("production-claim-{index}"),
                std::slice::from_ref(&scope),
                &[&format!("production-source-{index}")],
            );
        }

        let (store, collection) = collect_lexical_candidates(
            store,
            &identity,
            &recall_tokens(),
            32,
            &LexicalFallbackLimits::default(),
        )
        .unwrap();

        assert!(collection.candidates.len() > 1);
        assert_eq!(collection.distinct_memories, 5);
        assert_eq!(collection.candidates.len(), 5);

        let unique_ids: HashSet<&str> = collection
            .candidates
            .iter()
            .map(|candidate| candidate.memory_id.as_str())
            .collect();

        assert_eq!(unique_ids.len(), collection.candidates.len());

        drop(store);
    }

    /// SQL scope intersection is insufficient for context admission.
    /// A Memory intersecting only one of two requested scopes must be rejected
    /// by the production collector's full containment check.
    #[test]
    fn candidate_collection_respects_scope() {
        let scope_a = test_scope("scope-a");
        let scope_b = test_scope("scope-b");

        let identity = test_identity(vec![scope_a.clone(), scope_b.clone()]);
        let sqlite = SqliteMemoryStorage::in_memory().unwrap();
        let mut store = MemoryStore::new(sqlite);

        write_test_memory(
            &mut store,
            "scope-boundary-memory",
            "scope-boundary-claim",
            std::slice::from_ref(&scope_a),
            &["scope-boundary-source"],
        );

        let (store, collection) = collect_lexical_candidates(
            store,
            &identity,
            &recall_tokens(),
            32,
            &LexicalFallbackLimits::default(),
        )
        .unwrap();

        // Commit-log scope filtering admits the row (intersection), but full
        // containment runs before token matching so an out-of-scope Memory never
        // consumes a scan budget or counts as a raw hit.
        assert_eq!(collection.raw_hits, 0);
        assert_eq!(collection.distinct_memories, 0);
        assert_eq!(collection.scope_rejected, 1);
        assert!(collection.candidates.is_empty());

        drop(store);
    }

    /// Historical commit records for one Memory must not become multiple
    /// ContextCandidates or resurrect an older revision.
    #[test]
    fn candidate_collection_collapses_historical_change_records() {
        let scope = test_scope("duplicates");
        let identity = test_identity(vec![scope.clone()]);
        let sqlite = SqliteMemoryStorage::in_memory().unwrap();
        let mut store = MemoryStore::new(sqlite);

        let (memory_id, first_version_id) = write_test_memory(
            &mut store,
            "duplicate-memory",
            "duplicate-claim",
            std::slice::from_ref(&scope),
            &["duplicate-source"],
        );

        // A second revision of the same Memory also matches the query, so the
        // commit log holds two matching records for one Memory.
        let second_version_id = test_id("version-duplicate-memory-v2");
        let claim = Claim {
            claim_id: test_id("duplicate-claim-v2"),
            subject_ref: test_id("subject-duplicate-memory"),
            predicate: "contains".into(),
            object_value: "needle searchable content duplicate-memory v2".into(),
            polarity: "affirm".into(),
            epistemic_status: EpistemicStatus::Observed,
            confidence: None,
            temporal_ref: None,
            asserted_at: "2026-12-02T00:00:00Z".into(),
            scope_refs: std::slice::from_ref(&scope).to_vec(),
            qualifiers: vec!["observed".into()],
            evidence_refs: vec![test_id("evidence-duplicate-memory-v2")],
        };

        store
            .write_revision(
                RevisionWrite {
                    memory_id: test_id(&memory_id),
                    expected_current_version: Some(test_id(&first_version_id)),
                    revision: MemoryVersion {
                        memory_version_id: second_version_id.clone(),
                        memory_id: test_id(&memory_id),
                        version_number: 2,
                        parent_version_id: Some(test_id(&first_version_id)),
                        created_at: "2026-12-02T00:00:00Z".into(),
                        author_kind: "test".into(),
                        change_reason: "second test revision".into(),
                        claims: vec![claim],
                        entity_refs: Vec::new(),
                        relation_refs: Vec::new(),
                        source_refs: vec![test_id("duplicate-source")],
                        provenance_refs: Vec::new(),
                        content_digest: "digest-duplicate-memory-v2".into(),
                        schema_version: "1".into(),
                    },
                    idempotency_key: "test:duplicate-memory-v2".into(),
                    request_digest: "digest-duplicate-memory-v2".into(),
                },
                std::slice::from_ref(&scope),
            )
            .unwrap();

        let (store, collection) = collect_lexical_candidates(
            store,
            &identity,
            &recall_tokens(),
            32,
            &LexicalFallbackLimits::default(),
        )
        .unwrap();

        // Only the current revision is a hit; the historical record is skipped.
        assert_eq!(collection.raw_hits, 1);
        assert_eq!(collection.distinct_memories, 1);
        assert_eq!(collection.candidates.len(), 1);

        assert_eq!(collection.candidates[0].memory_id.as_str(), memory_id);
        assert_eq!(
            collection.candidates[0].memory_version_id.as_str(),
            second_version_id.as_str()
        );

        drop(store);
    }

    #[test]
    fn activation_policy_rejects_extra_unauthorized_candidate_scope() {
        let scope_a = test_scope("activation-scope-authorized");
        let scope_b = test_scope("activation-scope-unauthorized");

        let identity = test_identity(vec![scope_a.clone()]);
        let mut candidate = activation_test_candidate(&scope_a, "activation-extra-scope-memory");

        // One matching scope must not authorize an additional scope.
        candidate.scope_refs.push(scope_b);

        let authority = CliAuthoritySnapshot {
            active_forget_fence_cursor: 20,
            required_commit_cursor: 100,
            required_permission_epoch: 7,
            fenced_memory_ids: BTreeSet::new(),
            authority_verified: true,
        };

        let result = gate_candidates_with_activation_policy(
            &[candidate],
            &identity,
            &authority,
            memory_runtime::verified_read::GapState::KnownNoGap,
        );

        assert!(
            result.is_err(),
            "a candidate with an unauthorized additional scope must be denied"
        );

        assert!(result
            .unwrap_err()
            .contains("outside identity authorization"));
    }

    #[test]
    fn empty_identity_scopes_fail_closed() {
        let scope = test_scope("empty-identity-scopes");
        let mut identity = test_identity(Vec::new());
        identity.scope_refs.clear();

        let candidate = activation_test_candidate(&scope, "empty-identity-scopes-memory");

        let authority = CliAuthoritySnapshot {
            active_forget_fence_cursor: 20,
            required_commit_cursor: 100,
            required_permission_epoch: 7,
            fenced_memory_ids: BTreeSet::new(),
            authority_verified: true,
        };

        let error = gate_candidates_with_activation_policy(
            &[candidate],
            &identity,
            &authority,
            memory_runtime::verified_read::GapState::KnownNoGap,
        )
        .unwrap_err();

        assert_eq!(
            error,
            "activation policy requires at least one identity scope"
        );
    }

    #[test]
    fn namespace_forget_fence_uses_namespace_key_not_scope_id() {
        let scope = test_scope("x");
        assert_eq!(scope.scope_id.as_str(), "scope-x");
        assert_eq!(scope.namespace_key, "user:x");
        let identity = test_identity(vec![scope.clone()]);
        let candidate = activation_test_candidate(&scope, "namespace-fenced-memory");
        let storage_db = TemporaryDatabase::new("namespace-fence-storage");
        let event_db = TemporaryDatabase::new("namespace-fence-event");
        let _ = SqliteMemoryStorage::open(storage_db.path()).unwrap();

        let fence = AuthoritativeForgetFence::open(event_db.path()).unwrap();
        fence
            .apply_projection(
                &memory_event_store_sqlite::authoritative_fence::AuthoritativeFenceProjection {
                    namespace_key: "user:x".into(),
                    issuer: D_AUTHORITY_ISSUER.into(),
                    d_fence_generation: 41,
                    d_commit_cursor: 141,
                    i_permission_epoch: 11,
                    reason_digest: "namespace-fence-test".into(),
                },
            )
            .unwrap();

        let authority = read_cli_authority_snapshot(
            storage_db.path(),
            event_db.path(),
            &identity,
            std::slice::from_ref(&candidate),
        )
        .unwrap();
        assert!(authority
            .fenced_memory_ids
            .contains("namespace-fenced-memory"));

        let (retained, audit) = gate_candidates_with_activation_policy(
            &[candidate],
            &identity,
            &authority,
            memory_runtime::verified_read::GapState::KnownNoGap,
        )
        .unwrap();
        assert!(retained.is_empty());
        assert_eq!(audit[0].outcome, ActivationOutcome::Exclude);
        assert!(audit[0]
            .reason_codes
            .contains(&memory_runtime::activation_policy::ActivationReasonCode::ForgetFenced));
    }

    #[test]
    fn legacy_version_forget_is_detected_by_cli_authority_snapshot_and_revalidation() {
        let scope = test_scope("legacy-version-forget");
        let identity = test_identity(vec![scope.clone()]);
        let storage_db = TemporaryDatabase::new("legacy-version-forget-storage");
        let event_db = TemporaryDatabase::new("legacy-version-forget-event");
        let mut store = MemoryStore::new(SqliteMemoryStorage::open(storage_db.path()).unwrap());
        let (memory_id, version_id) = write_test_memory(
            &mut store,
            "legacy-version-forget-memory",
            "legacy-version-forget-claim",
            std::slice::from_ref(&scope),
            &["legacy-version-forget-source"],
        );
        let candidate = activation_test_candidate(&scope, &memory_id);
        let original = read_cli_authority_snapshot(
            storage_db.path(),
            event_db.path(),
            &identity,
            std::slice::from_ref(&candidate),
        )
        .unwrap();

        let fenced_memory_id = test_id(&memory_id);
        let fenced_version_id = test_id(&version_id);
        let auth_conn = rusqlite::Connection::open(storage_db.path()).unwrap();
        memory_storage_sqlite::authority::DAuthorityPort::advance_fence_for_target(
            &memory_storage_sqlite::authority::SqliteDAuthority,
            &auth_conn,
            &memory_storage_sqlite::authority::AdvanceFenceRequest {
                target_kind: StorageCanonicalFenceTargetKind::Version,
                target_id: fenced_version_id.clone(),
                memory_id: fenced_memory_id.clone(),
                reason_digest: "legacy-version-forget-reason".into(),
            },
        )
        .unwrap();

        assert_eq!(
            store
                .forget_version(
                    &fenced_memory_id,
                    &fenced_version_id,
                    "legacy-version-forget-reason",
                    std::slice::from_ref(&scope),
                )
                .unwrap(),
            1
        );

        let current = read_cli_authority_snapshot(
            storage_db.path(),
            event_db.path(),
            &identity,
            std::slice::from_ref(&candidate),
        )
        .unwrap();
        assert!(current.fenced_memory_ids.contains(&memory_id));
        let retained = BTreeSet::from([memory_id]);
        assert!(revalidate_cli_authority_snapshot(
            storage_db.path(),
            event_db.path(),
            &identity,
            std::slice::from_ref(&candidate),
            &original,
            &retained,
        )
        .is_err());
    }

    #[test]
    fn missing_candidate_permission_epoch_fails_closed_when_required_epoch_advances() {
        let scope = test_scope("missing-permission-epoch");
        let identity = test_identity(vec![scope.clone()]);
        let candidate = activation_test_candidate(&scope, "missing-permission-epoch-memory");
        let authority = CliAuthoritySnapshot {
            active_forget_fence_cursor: 20,
            required_commit_cursor: 100,
            required_permission_epoch: 7,
            fenced_memory_ids: BTreeSet::new(),
            authority_verified: true,
        };

        let (retained, audit) = gate_candidates_with_activation_policy(
            &[candidate],
            &identity,
            &authority,
            memory_runtime::verified_read::GapState::KnownNoGap,
        )
        .unwrap();
        assert!(retained.is_empty());
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].outcome, ActivationOutcome::Exclude);
        assert!(audit[0].reason_codes.contains(
            &memory_runtime::activation_policy::ActivationReasonCode::PermissionEpochMismatch
        ));
    }

    #[test]
    fn activation_audit_persists_append_only_with_authority_fields() {
        let scope = test_scope("activation-audit-append");
        let identity = test_identity(vec![scope.clone()]);
        let candidate = activation_test_candidate(&scope, "activation-audit-append-memory");

        let authority = CliAuthoritySnapshot {
            active_forget_fence_cursor: 20,
            required_commit_cursor: 0,
            required_permission_epoch: 7,
            fenced_memory_ids: BTreeSet::new(),
            authority_verified: true,
        };

        let (_, records) = gate_candidates_with_activation_policy(
            &[candidate],
            &identity,
            &authority,
            memory_runtime::verified_read::GapState::KnownNoGap,
        )
        .unwrap();

        assert_eq!(records.len(), 1);

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        let audit_path = std::env::temp_dir().join(format!(
            "brain-cli-activation-audit-{}-{unique}.jsonl",
            std::process::id()
        ));

        persist_activation_audit(&audit_path, &records).unwrap();
        persist_activation_audit(&audit_path, &records).unwrap();

        let content = fs::read_to_string(&audit_path).unwrap();
        let lines: Vec<&str> = content.lines().collect();

        assert_eq!(lines.len(), 2, "both writes must be preserved");

        for line in lines {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();

            assert_eq!(row["permission_epoch"], 0);
            assert_eq!(row["forget_fence_cursor"], 20);

            assert!(
                row["reason_codes"].is_array(),
                "reason_codes must be a JSON array"
            );

            assert!(
                !row["reason_codes"].as_array().unwrap().is_empty(),
                "audit must preserve decision reason codes"
            );
        }

        fs::remove_file(&audit_path).unwrap();
    }

    #[test]
    fn authoritative_storage_forget_fence_is_enforced_by_compile_gate() {
        let scope = test_scope("storage-authoritative-forget");
        let identity = test_identity(vec![scope.clone()]);

        let storage_database = TemporaryDatabase::new("storage-authoritative-forget");
        let event_database = TemporaryDatabase::new("event-authoritative-forget");

        let mut store =
            MemoryStore::new(SqliteMemoryStorage::open(storage_database.path()).unwrap());

        let (memory_id, version_id) = write_test_memory(
            &mut store,
            "storage-authoritative-forget-memory",
            "storage-authoritative-forget-claim",
            std::slice::from_ref(&scope),
            &["storage-authoritative-forget-source"],
        );

        let mut storage = store.into_storage();

        {
            let auth_conn = rusqlite::Connection::open(storage_database.path()).unwrap();
            auth_conn.execute(
                "INSERT OR IGNORE INTO memory_transport_identities (principal_id, tenant_id, principal_class, status, created_at, revoked_at) VALUES ('cli-test-principal', 'cli-test-tenant', 'service', 'active', '2026-12-03T00:00:00Z', NULL)",
                [],
            ).unwrap();
            auth_conn.execute(
                "INSERT OR REPLACE INTO memory_authorization_epochs (principal_id, tenant_id, grant_domain, epoch) VALUES ('cli-test-principal', 'cli-test-tenant', 'memory', 1)",
                [],
            ).unwrap();
            auth_conn.execute(
                "INSERT OR IGNORE INTO memory_authorization_grants (principal_id, tenant_id, grant_domain, scope_id, epoch, status) VALUES ('cli-test-principal', 'cli-test-tenant', 'memory', 'memory:forget', 1, 'active')",
                [],
            ).unwrap();
        }
        let required = vec![
            "memory:forget".to_owned(),
            format!("memory:forget:{memory_id}"),
        ];
        let auth = memory_storage_sqlite::forget::ForgetAuthorization {
            principal_id: "cli-test-principal",
            tenant_id: "cli-test-tenant",
            nonce: "nonce-cli-compile-gate",
            required_scopes: &required,
        };
        storage
            .forget_t1_authorized(
                &test_id(&memory_id),
                "storage-authoritative-forget-reason",
                std::slice::from_ref(&scope),
                &auth,
            )
            .unwrap();

        drop(storage);

        let candidate = ContextCandidate {
            entry_id: test_id("entry-storage-authoritative-forget"),
            memory_id: test_id(&memory_id),
            memory_version_id: test_id(&version_id),
            memory_lifecycle: MemoryLifecycle::Active,
            scope_refs: vec![scope],
            tier: ContextTier::P0,
            priority: 0,
            activation_reason: "lexical test recall".to_owned(),
            rendered_content: "activation policy test content".to_owned(),
            source_refs: vec![test_id("storage-authoritative-forget-source")],
            evidence_refs: vec![test_id("storage-authoritative-forget-evidence")],
            epistemic_qualifiers: vec!["observed".to_owned()],
            content_hash: "test-content-hash".to_owned(),
            taint: memory_domain::TaintSet::clean(),
        };

        let snapshot =
            read_authority_snapshot(storage_database.path(), event_database.path(), &identity)
                .unwrap();

        let validation = validate_candidate_fences(
            storage_database.path(),
            event_database.path(),
            std::slice::from_ref(&candidate),
        )
        .unwrap();

        // The pre-search snapshot carries watermarks and namespace fences only;
        // candidate-level targets are the post-search half.
        assert_eq!(snapshot.active_forget_fence_cursor, 1);
        assert_eq!(snapshot.required_commit_cursor, 1);
        assert_eq!(snapshot.required_permission_epoch, 1);
        assert!(snapshot.fenced_namespaces.is_empty());
        assert!(validation.fenced_memory_ids.contains(&memory_id));

        let authority =
            merge_authority_snapshot(snapshot, validation, std::slice::from_ref(&candidate));

        assert!(authority.authority_verified);
        assert_eq!(authority.active_forget_fence_cursor, 1);
        assert_eq!(authority.required_commit_cursor, 1);
        assert_eq!(authority.required_permission_epoch, 1);
        assert!(authority.fenced_memory_ids.contains(&memory_id));

        let (retained, audit) = gate_candidates_with_activation_policy(
            &[candidate],
            &identity,
            &authority,
            memory_runtime::verified_read::GapState::KnownNoGap,
        )
        .unwrap();

        assert!(retained.is_empty());
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].outcome, ActivationOutcome::Exclude);
        assert!(
            audit[0]
                .reason_codes
                .contains(&memory_runtime::activation_policy::ActivationReasonCode::ForgetFenced),
            "the storage-authoritative fence must be the exclusion reason"
        );
    }

    #[test]
    fn non_empty_commit_log_without_fences_rejects_zero_cursor_candidate() {
        let scope = test_scope("non-empty-commit-log-without-fences");
        let identity = test_identity(vec![scope.clone()]);
        let storage_database = TemporaryDatabase::new("non-empty-commit-log-storage");
        let event_database = TemporaryDatabase::new("non-empty-commit-log-event");

        let mut store =
            MemoryStore::new(SqliteMemoryStorage::open(storage_database.path()).unwrap());
        let (memory_id, version_id) = write_test_memory(
            &mut store,
            "non-empty-commit-log-memory",
            "non-empty-commit-log-claim",
            std::slice::from_ref(&scope),
            &["non-empty-commit-log-source"],
        );
        drop(store);

        let _event_store = SqliteEventStore::open(event_database.path()).unwrap();

        let candidate = {
            let mut candidate = activation_test_candidate(&scope, &memory_id);
            candidate.memory_version_id = test_id(&version_id);
            candidate
        };

        let snapshot =
            read_authority_snapshot(storage_database.path(), event_database.path(), &identity)
                .unwrap();
        let validation = validate_candidate_fences(
            storage_database.path(),
            event_database.path(),
            std::slice::from_ref(&candidate),
        )
        .unwrap();
        let authority =
            merge_authority_snapshot(snapshot, validation, std::slice::from_ref(&candidate));

        // The canonical commit log has rows, but no D fence frontier exists.
        // The candidate cursor alone is candidate metadata, never authority.
        assert_eq!(authority.required_commit_cursor, 0);

        let (admitted, audit) = gate_candidates_with_activation_policy(
            std::slice::from_ref(&candidate),
            &identity,
            &authority,
            memory_runtime::verified_read::GapState::KnownNoGap,
        )
        .unwrap();

        assert!(admitted.is_empty());
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].outcome, ActivationOutcome::Exclude);
        assert!(audit[0]
            .reason_codes
            .contains(&memory_runtime::activation_policy::ActivationReasonCode::CommitCursorLag));
    }

    #[test]
    fn multiple_memories_at_distinct_commit_sequences_remain_eligible() {
        let scope = test_scope("distinct-commit-sequences");
        let identity = test_identity(vec![scope.clone()]);
        let storage_database = TemporaryDatabase::new("distinct-commit-storage");
        let event_database = TemporaryDatabase::new("distinct-commit-event");

        let mut store =
            MemoryStore::new(SqliteMemoryStorage::open(storage_database.path()).unwrap());

        write_test_memory(
            &mut store,
            "distinct-commit-memory-a",
            "distinct-commit-claim-a",
            std::slice::from_ref(&scope),
            &["distinct-commit-source-a"],
        );
        write_test_memory(
            &mut store,
            "distinct-commit-memory-b",
            "distinct-commit-claim-b",
            std::slice::from_ref(&scope),
            &["distinct-commit-source-b"],
        );

        let (store, collection) = collect_lexical_candidates(
            store,
            &identity,
            &recall_tokens(),
            32,
            &LexicalFallbackLimits::default(),
        )
        .unwrap();
        drop(store);

        assert_eq!(collection.candidates.len(), 2);
        assert_eq!(collection.commit_cursors.len(), 2);
        assert_ne!(collection.commit_cursors[0], collection.commit_cursors[1]);
        assert!(collection.commit_cursors.iter().all(|cursor| *cursor > 0));

        let snapshot =
            read_authority_snapshot(storage_database.path(), event_database.path(), &identity)
                .unwrap();
        let validation = validate_candidate_fences(
            storage_database.path(),
            event_database.path(),
            &collection.candidates,
        )
        .unwrap();
        let authority = merge_authority_snapshot(snapshot, validation, &collection.candidates);

        assert!(authority.authority_verified);
        // No D fence frontier is recorded, so no commit-log maximum is
        // consulted or synthesized: distinct committed cursors stay eligible.
        assert_eq!(authority.required_commit_cursor, 0);

        let (admitted, audit) = gate_candidates_with_activation_policy_and_cursors(
            &collection.candidates,
            Some(&collection.commit_cursors),
            &identity,
            &authority,
            memory_runtime::verified_read::GapState::KnownNoGap,
        )
        .unwrap();

        assert_eq!(admitted.len(), 2);
        assert_eq!(audit.len(), 2);
        assert!(audit
            .iter()
            .all(|record| record.outcome == ActivationOutcome::RecommendNow));
    }

    #[test]
    fn activation_policy_excludes_fenced_memory_ids() {
        let scope = test_scope("activation-fence");
        let identity = test_identity(vec![scope.clone()]);
        let candidate = activation_test_candidate(&scope, "activation-fenced-memory");
        let fenced = BTreeSet::from(["activation-fenced-memory".to_owned()]);

        let (retained, audit) = gate_candidates_with_activation_policy(
            &[candidate],
            &identity,
            &CliAuthoritySnapshot {
                active_forget_fence_cursor: 20,
                required_commit_cursor: 0,
                required_permission_epoch: 7,
                fenced_memory_ids: fenced,
                authority_verified: true,
            },
            memory_runtime::verified_read::GapState::KnownNoGap,
        )
        .unwrap();

        assert!(retained.is_empty());
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].outcome, ActivationOutcome::Exclude);
        assert!(audit[0]
            .reason_codes
            .contains(&memory_runtime::activation_policy::ActivationReasonCode::ForgetFenced));
    }

    #[test]
    fn activation_policy_fails_closed_when_verified_index_has_gap() {
        let scope = test_scope("activation-index-gap");
        let identity = test_identity(vec![scope.clone()]);
        let candidates = vec![
            activation_test_candidate(&scope, "activation-gap-memory-a"),
            activation_test_candidate(&scope, "activation-gap-memory-b"),
        ];

        let (retained, audit) = gate_candidates_with_activation_policy(
            &candidates,
            &identity,
            &CliAuthoritySnapshot {
                active_forget_fence_cursor: 20,
                required_commit_cursor: 0,
                required_permission_epoch: 7,
                fenced_memory_ids: BTreeSet::new(),
                authority_verified: true,
            },
            memory_runtime::verified_read::GapState::KnownGap,
        )
        .unwrap();

        assert!(retained.is_empty());
        assert_eq!(audit.len(), 2);
        assert!(audit.iter().all(|record| {
            record.outcome == ActivationOutcome::Exclude
                && record.reason_codes.contains(
                    &memory_runtime::activation_policy::ActivationReasonCode::IndexGapOrUnverified,
                )
        }));
    }

    #[test]
    fn activation_adapter_rejects_unverified_authority() {
        let scope = test_scope("activation-authority");
        let identity = test_identity(vec![scope.clone()]);
        let candidate = activation_test_candidate(&scope, "activation-authority");

        let (retained, audit) = gate_candidates_with_activation_policy(
            &[candidate],
            &identity,
            &CliAuthoritySnapshot {
                active_forget_fence_cursor: 20,
                required_commit_cursor: 100,
                required_permission_epoch: 7,
                fenced_memory_ids: BTreeSet::new(),
                authority_verified: false,
            },
            memory_runtime::verified_read::GapState::KnownNoGap,
        )
        .unwrap();

        assert!(retained.is_empty());
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].outcome, ActivationOutcome::Exclude);
        assert!(audit[0]
            .reason_codes
            .iter()
            .any(|reason| format!("{reason:?}") == "AuthorityUnknown"));
    }

    #[test]
    fn disputed_qualifier_preserves_conflict_and_warning() {
        let scope = test_scope("activation-disputed");
        let mut candidate = activation_test_candidate(&scope, "activation-disputed");
        candidate.epistemic_qualifiers.push("Disputed".to_owned());

        let decision = activation_test_decision(&candidate, 1);
        assert_eq!(decision.outcome, ActivationOutcome::RequireExplicitRecall);
        assert!(decision.reason_codes.contains(
            &memory_runtime::activation_policy::ActivationReasonCode::UnresolvedConflictPreserved
        ));
        let warning = decision.conflict_warning.unwrap();
        candidate.epistemic_qualifiers.push(warning);
        assert!(candidate
            .epistemic_qualifiers
            .iter()
            .any(|q| { q.to_ascii_lowercase().contains("unresolved conflict") }));
    }
    #[test]
    fn empty_evidence_refs_require_explicit_recall() {
        let scope = test_scope("activation-no-evidence");
        let mut candidate = activation_test_candidate(&scope, "activation-no-evidence");
        candidate.evidence_refs.clear();

        let decision = activation_test_decision(&candidate, 1);
        assert_eq!(decision.outcome, ActivationOutcome::RequireExplicitRecall);
        assert!(decision.reason_codes.contains(
            &memory_runtime::activation_policy::ActivationReasonCode::ExplicitRecallRequired
        ));
    }
    #[test]
    fn disputed_without_evidence_requires_explicit_recall_and_preserves_conflict() {
        let scope = test_scope("activation-disputed-no-evidence");
        let mut candidate = activation_test_candidate(&scope, "activation-disputed-no-evidence");
        candidate
            .epistemic_qualifiers
            .push("conflicting".to_owned());
        candidate.evidence_refs.clear();

        let decision = activation_test_decision(&candidate, 1);
        assert_eq!(decision.outcome, ActivationOutcome::RequireExplicitRecall);
        assert!(decision.reason_codes.contains(
            &memory_runtime::activation_policy::ActivationReasonCode::ExplicitRecallRequired
        ));
        assert!(decision.reason_codes.contains(
            &memory_runtime::activation_policy::ActivationReasonCode::UnresolvedConflictPreserved
        ));
        assert!(decision.conflict_warning.is_some());
    }
    #[test]
    fn zero_watermark_without_d_empty_store_proof_excludes_zero_cursor_candidate() {
        let scope = test_scope("verified-empty-store-audit");
        let identity = test_identity(vec![scope.clone()]);
        let candidate = activation_test_candidate(&scope, "verified-empty-store-audit");
        let authority = CliAuthoritySnapshot {
            active_forget_fence_cursor: 0,
            required_commit_cursor: 0,
            required_permission_epoch: 0,
            fenced_memory_ids: BTreeSet::new(),
            authority_verified: true,
        };

        let (admitted, audit) = gate_candidates_with_activation_policy(
            std::slice::from_ref(&candidate),
            &identity,
            &authority,
            memory_runtime::verified_read::GapState::KnownNoGap,
        )
        .unwrap();

        assert!(admitted.is_empty());
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].outcome, ActivationOutcome::Exclude);
        assert_eq!(audit[0].score_milli, 0);
        assert!(audit[0]
            .reason_codes
            .contains(&memory_runtime::activation_policy::ActivationReasonCode::CommitCursorLag));
    }

    #[test]
    fn zero_watermark_without_d_empty_store_proof_excludes_over_budget_zero_cursor_candidate() {
        let scope = test_scope("verified-empty-store-over-budget");
        let identity = test_identity(vec![scope.clone()]);
        let mut candidate = activation_test_candidate(&scope, "verified-empty-store-over-budget");
        candidate.rendered_content = "x".repeat(CLI_ACTIVATION_TOKEN_BUDGET + 1);

        let authority = CliAuthoritySnapshot {
            active_forget_fence_cursor: 0,
            required_commit_cursor: 0,
            required_permission_epoch: 0,
            fenced_memory_ids: BTreeSet::new(),
            authority_verified: true,
        };

        let (admitted, audit) = gate_candidates_with_activation_policy(
            std::slice::from_ref(&candidate),
            &identity,
            &authority,
            memory_runtime::verified_read::GapState::KnownNoGap,
        )
        .unwrap();

        assert!(admitted.is_empty());
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].outcome, ActivationOutcome::Exclude);
        assert_eq!(audit[0].score_milli, 0);
        assert!(audit[0]
            .reason_codes
            .contains(&memory_runtime::activation_policy::ActivationReasonCode::CommitCursorLag));
        assert!(!audit[0].reason_codes.contains(
            &memory_runtime::activation_policy::ActivationReasonCode::OverBudgetDeferred
        ));
        assert!(audit[0].estimated_tokens > CLI_ACTIVATION_TOKEN_BUDGET);
    }

    #[test]
    fn zero_watermark_unknown_cursor_never_recommends_now() {
        let scope = test_scope("zero-watermark-unknown-cursor");
        let identity = test_identity(vec![scope.clone()]);
        let candidate = activation_test_candidate(&scope, "zero-watermark-unknown-cursor");
        let authority = CliAuthoritySnapshot {
            active_forget_fence_cursor: 0,
            required_commit_cursor: 0,
            required_permission_epoch: 0,
            fenced_memory_ids: BTreeSet::new(),
            authority_verified: false,
        };

        let (retained, audit) = gate_candidates_with_activation_policy(
            &[candidate],
            &identity,
            &authority,
            memory_runtime::verified_read::GapState::KnownNoGap,
        )
        .unwrap();

        assert!(retained.is_empty());
        assert_eq!(audit[0].outcome, ActivationOutcome::Exclude);
        assert!(audit[0]
            .reason_codes
            .contains(&memory_runtime::activation_policy::ActivationReasonCode::AuthorityUnknown));
    }

    #[test]
    fn unknown_zero_commit_cursor_fails_closed_when_required_cursor_advances() {
        let scope = test_scope("unknown-commit-cursor");
        let identity = test_identity(vec![scope.clone()]);
        let candidate = activation_test_candidate(&scope, "unknown-commit-cursor-memory");
        let gate = CliAuthoritySnapshot {
            active_forget_fence_cursor: 20,
            required_commit_cursor: 100,
            required_permission_epoch: 0,
            fenced_memory_ids: BTreeSet::new(),
            authority_verified: true,
        };

        let (retained, audit) = gate_candidates_with_activation_policy(
            &[candidate],
            &identity,
            &gate,
            memory_runtime::verified_read::GapState::KnownNoGap,
        )
        .unwrap();

        assert!(retained.is_empty());
        assert_eq!(audit[0].outcome, ActivationOutcome::Exclude);
        assert!(audit[0]
            .reason_codes
            .contains(&memory_runtime::activation_policy::ActivationReasonCode::CommitCursorLag));
    }

    /// A fired budget returns a deterministic prefix and reports the stop reason.
    #[test]
    fn bounded_lexical_scan_truncates_on_max_versions() {
        let scope = test_scope("bounded-truncate");
        let identity = test_identity(vec![scope.clone()]);

        let sqlite = SqliteMemoryStorage::in_memory().unwrap();
        let mut store = MemoryStore::new(sqlite);

        for index in 0..2 {
            write_test_memory(
                &mut store,
                &format!("bounded-truncate-memory-{index}"),
                &format!("bounded-truncate-claim-{index}"),
                std::slice::from_ref(&scope),
                &[&format!("bounded-truncate-source-{index}")],
            );
        }

        let limits = LexicalFallbackLimits {
            max_versions: 1,
            ..LexicalFallbackLimits::default()
        };

        let (store, collection) =
            collect_lexical_candidates(store, &identity, &recall_tokens(), 32, &limits).unwrap();
        drop(store);

        assert!(
            !collection.complete,
            "a fired budget must not report completion"
        );
        assert_eq!(collection.stop_reason, LexicalStopReason::MaxVersions);
        assert_eq!(collection.scanned_versions, 1);
        assert_eq!(collection.candidates.len(), 1);
        assert_eq!(collection.commit_cursors.len(), 1);
    }

    /// The FTS index may contain a matching document, but that document is
    /// not a production admission candidate unless the canonical current
    /// revision independently matches the query.
    #[test]
    fn production_admission_does_not_use_fts5_hits() {
        let scope = test_scope("fts-exclusion");
        let identity = test_identity(vec![scope.clone()]);
        let database = TemporaryDatabase::new("fts-admission-exclusion");

        // Write a canonical revision whose Claim does not contain "ftsneedle".
        let sqlite = SqliteMemoryStorage::open(database.path()).unwrap();
        let mut store = MemoryStore::new(sqlite);
        let (memory_id, version_id) = write_test_memory(
            &mut store,
            "fts-exclusion-memory",
            "fts-exclusion-claim",
            std::slice::from_ref(&scope),
            &["fts-exclusion-source"],
        );
        drop(store);

        // Add an FTS-only match for the existing canonical target.
        let mut sqlite = SqliteMemoryStorage::open(database.path()).unwrap();
        sqlite
            .upsert_fts5_entry(
                &memory_id,
                &version_id,
                "ftsneedle",
                std::slice::from_ref(&scope),
            )
            .unwrap();

        let fts_response = sqlite
            .search_fts5(
                &memory_storage_sqlite::fts5::Fts5SearchRequest {
                    partition_id: "rt02-admission-exclusion".into(),
                    query: "ftsneedle".into(),
                    limit: 10,
                    consistency: memory_storage_sqlite::fts5::Fts5ConsistencyMode::NonStrict,
                },
                std::slice::from_ref(&scope),
            )
            .unwrap();

        assert_eq!(
            fts_response.hits.len(),
            1,
            "fixture must prove that FTS5 really can find the indexed document"
        );
        assert_eq!(fts_response.hits[0].memory_id, memory_id);
        drop(sqlite);

        // Production admission reopens the same database and uses only the
        // canonical MemoryStore commit-log/current-revision path.
        let store = MemoryStore::new(SqliteMemoryStorage::open(database.path()).unwrap());
        let limits = LexicalFallbackLimits::default();
        let tokens = vec!["ftsneedle".to_owned()];

        let (store, collection) =
            collect_lexical_candidates(store, &identity, &tokens, 32, &limits).unwrap();
        drop(store);

        assert_eq!(
            collection.raw_hits, 0,
            "the canonical Claim does not contain the FTS-only term"
        );
        assert!(
            collection.candidates.is_empty(),
            "an FTS5 hit must never be admitted as a production candidate"
        );
        assert!(
            collection.complete,
            "the canonical log scan completed; FTS5 absence is not a scan gap"
        );
    }

    #[test]
    fn bounded_lexical_scan_truncates_on_max_scan_bytes() {
        let scope = test_scope("max-scan-bytes");
        let identity = test_identity(vec![scope.clone()]);

        let sqlite = SqliteMemoryStorage::in_memory().unwrap();
        let mut store = MemoryStore::new(sqlite);

        write_test_memory(
            &mut store,
            "max-scan-bytes-memory",
            "max-scan-bytes-claim",
            std::slice::from_ref(&scope),
            &["max-scan-bytes-source"],
        );

        let limits = LexicalFallbackLimits {
            max_scan_bytes: 1,
            ..LexicalFallbackLimits::default()
        };

        let (store, collection) =
            collect_lexical_candidates(store, &identity, &recall_tokens(), 32, &limits).unwrap();
        drop(store);

        assert!(!collection.complete);
        assert_eq!(collection.stop_reason, LexicalStopReason::MaxScanBytes);
        assert_eq!(collection.scanned_versions, 1);
        assert_eq!(
            collection.scanned_bytes, 0,
            "the oversized serialized Claims value must be rejected before charging bytes"
        );
        assert!(collection.candidates.is_empty());
    }

    #[test]
    fn bounded_lexical_scan_rejects_max_tokens_before_scanning() {
        let scope = test_scope("max-tokens");
        let identity = test_identity(vec![scope.clone()]);

        let sqlite = SqliteMemoryStorage::in_memory().unwrap();
        let store = MemoryStore::new(sqlite);

        let limits = LexicalFallbackLimits {
            max_tokens: 1,
            ..LexicalFallbackLimits::default()
        };
        let tokens = vec!["first".to_owned(), "second".to_owned()];

        let error = match collect_lexical_candidates(store, &identity, &tokens, 32, &limits) {
            Ok(_) => panic!("an over-budget query must fail closed"),
            Err(error) => error,
        };

        assert!(
            error.contains("lexical query exceeds max tokens: 2 > 1"),
            "unexpected max_tokens rejection: {error}"
        );
    }

    #[test]
    fn bounded_lexical_scan_truncates_on_max_candidates() {
        let scope = test_scope("max-candidates");
        let identity = test_identity(vec![scope.clone()]);

        let sqlite = SqliteMemoryStorage::in_memory().unwrap();
        let mut store = MemoryStore::new(sqlite);

        for index in 0..2 {
            write_test_memory(
                &mut store,
                &format!("max-candidates-memory-{index}"),
                &format!("max-candidates-claim-{index}"),
                std::slice::from_ref(&scope),
                &[&format!("max-candidates-source-{index}")],
            );
        }

        let limits = LexicalFallbackLimits {
            max_candidates: 1,
            ..LexicalFallbackLimits::default()
        };

        let (store, collection) =
            collect_lexical_candidates(store, &identity, &recall_tokens(), 32, &limits).unwrap();
        drop(store);

        assert!(!collection.complete);
        assert_eq!(collection.stop_reason, LexicalStopReason::MaxCandidates);
        assert_eq!(collection.candidates.len(), 1);
        assert_eq!(collection.commit_cursors.len(), 1);
        assert_eq!(collection.scanned_versions, 1);
    }

    #[test]
    fn bounded_lexical_scan_truncates_on_timeout_deadline() {
        let scope = test_scope("timeout");
        let identity = test_identity(vec![scope.clone()]);

        let sqlite = SqliteMemoryStorage::in_memory().unwrap();
        let mut store = MemoryStore::new(sqlite);

        write_test_memory(
            &mut store,
            "timeout-memory",
            "timeout-claim",
            std::slice::from_ref(&scope),
            &["timeout-source"],
        );

        let limits = LexicalFallbackLimits::default();
        let deadline = Instant::now();

        let (store, collection) = collect_lexical_candidates_until(
            store,
            &identity,
            &recall_tokens(),
            32,
            &limits,
            deadline,
        )
        .unwrap();
        drop(store);

        assert!(!collection.complete);
        assert_eq!(collection.stop_reason, LexicalStopReason::Timeout);
        assert_eq!(collection.scanned_versions, 0);
        assert!(collection.candidates.is_empty());
    }

    /// A truncated scan must reach the activation gate as an index gap, so a
    /// deterministic prefix never passes admission as a complete answer.
    #[test]
    fn bounded_lexical_truncation_reaches_the_gate_as_an_index_gap() {
        let scope = test_scope("bounded-truncate-gate");
        let identity = test_identity(vec![scope.clone()]);

        let sqlite = SqliteMemoryStorage::in_memory().unwrap();
        let mut store = MemoryStore::new(sqlite);

        for index in 0..2 {
            write_test_memory(
                &mut store,
                &format!("bounded-gap-memory-{index}"),
                &format!("bounded-gap-claim-{index}"),
                std::slice::from_ref(&scope),
                &[&format!("bounded-gap-source-{index}")],
            );
        }

        let limits = LexicalFallbackLimits {
            max_versions: 1,
            ..LexicalFallbackLimits::default()
        };

        let (store, collection) =
            collect_lexical_candidates(store, &identity, &recall_tokens(), 32, &limits).unwrap();
        drop(store);

        assert!(!collection.complete);

        let authority = CliAuthoritySnapshot {
            active_forget_fence_cursor: 0,
            required_commit_cursor: 0,
            required_permission_epoch: 0,
            fenced_memory_ids: BTreeSet::new(),
            authority_verified: true,
        };

        let (admitted, audit) = gate_candidates_with_activation_policy_and_cursors(
            &collection.candidates,
            Some(&collection.commit_cursors),
            &identity,
            &authority,
            if collection.complete {
                memory_runtime::verified_read::GapState::KnownNoGap
            } else {
                memory_runtime::verified_read::GapState::Unknown
            },
        )
        .unwrap();

        assert!(
            admitted.is_empty(),
            "a truncated scan must not be admitted as complete"
        );
        assert_eq!(audit.len(), collection.candidates.len());
        assert!(audit.iter().all(|record| {
            record.outcome == ActivationOutcome::Exclude
                && record.reason_codes.contains(
                    &memory_runtime::activation_policy::ActivationReasonCode::IndexGapStateUnknown,
                )
        }));
    }

    /// Same inputs must produce the same order: score desc, commit sequence
    /// desc, memory id asc.
    #[test]
    fn bounded_lexical_order_is_deterministic() {
        let scope = test_scope("bounded-order");
        let identity = test_identity(vec![scope.clone()]);

        let sqlite = SqliteMemoryStorage::in_memory().unwrap();
        let mut store = MemoryStore::new(sqlite);

        for index in 0..3 {
            write_test_memory(
                &mut store,
                &format!("bounded-order-memory-{index}"),
                &format!("bounded-order-claim-{index}"),
                std::slice::from_ref(&scope),
                &[&format!("bounded-order-source-{index}")],
            );
        }

        let limits = LexicalFallbackLimits::default();

        let memory_ids = |collection: &CandidateCollection| {
            collection
                .candidates
                .iter()
                .map(|candidate| candidate.memory_id.as_str().to_owned())
                .collect::<Vec<_>>()
        };

        let (store, first_collection) =
            collect_lexical_candidates(store, &identity, &recall_tokens(), 32, &limits).unwrap();
        let first = memory_ids(&first_collection);

        let (_store, second_collection) =
            collect_lexical_candidates(store, &identity, &recall_tokens(), 32, &limits).unwrap();
        let second = memory_ids(&second_collection);

        assert_eq!(first, second, "repeated scans must agree on order");
        // Equal scores, so the latest commit sequence wins.
        assert_eq!(first[0], "bounded-order-memory-2");
    }

    fn test_config_path(name: &str) -> PathBuf {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        std::env::temp_dir().join(format!(
            "brain-cli-nt05-{}-{id}-{name}.conf",
            std::process::id(),
        ))
    }

    #[test]
    fn nt05_config_overrides_merge_by_priority() {
        let baseline = LexicalFallbackLimits::default();

        let mut limits = baseline;

        // Configuration file: lowest external priority.
        let file = parse_lexical_fallback_config(
            concat!("max_scan_bytes = 1000\n", "max_versions = 2000\n",),
            "test-file",
        )
        .unwrap();

        apply_lexical_overrides(&mut limits, file);

        // Environment variables override the file.
        let environment = LexicalFallbackOverrides {
            max_scan_bytes: Some(3000),
            max_tokens: Some(40),
            ..Default::default()
        };

        apply_lexical_overrides(&mut limits, environment);

        // CLI overrides environment variables.
        let cli = LexicalFallbackOverrides {
            max_scan_bytes: Some(4000),
            ..Default::default()
        };

        apply_lexical_overrides(&mut limits, cli);

        // CLI wins for max_scan_bytes.
        assert_eq!(limits.max_scan_bytes, 4000);

        // Configuration file wins where no higher-priority source supplied an
        // override.
        assert_eq!(limits.max_versions, 2000);

        // Environment wins where the configuration file did not supply a value.
        assert_eq!(limits.max_tokens, 40);

        // Unspecified values remain equal to the embedded baseline.
        assert_eq!(limits.max_candidates, baseline.max_candidates);
        assert_eq!(limits.timeout, baseline.timeout);

        // The merged configuration remains valid.
        assert!(limits.validate().is_ok());
    }

    #[test]
    fn nt05_zero_budget_is_rejected() {
        let invalid_configs = [
            "max_scan_bytes = 0",
            "max_versions = 0",
            "max_tokens = 0",
            "max_candidates = 0",
            "timeout_ms = 0",
            "recall_limit = 0",
        ];

        for config in invalid_configs {
            assert!(
                parse_lexical_fallback_config(config, "zero-test").is_err(),
                "zero budget must fail: {config}"
            );
        }

        let zeroed = LexicalFallbackLimits {
            max_versions: 0,
            ..LexicalFallbackLimits::default()
        };

        assert!(zeroed.validate().is_err());
    }

    #[test]
    fn nt05_invalid_external_config_fails_closed() {
        let path = test_config_path("invalid");

        fs::write(&path, "max_scan_bytes = not-a-number\n").unwrap();

        let content = fs::read_to_string(&path).unwrap();

        let result = parse_lexical_fallback_config(&content, &path.display().to_string());

        let _ = fs::remove_file(&path);

        assert!(
            result.is_err(),
            "invalid external config must not fall back to defaults"
        );
    }

    #[test]
    fn nt05_embedded_defaults_are_available() {
        let limits = LexicalFallbackLimits::default();

        assert!(limits.validate().is_ok());

        let parsed = parse_lexical_fallback_config(NT05_DEFAULTS, "embedded-test").unwrap();

        assert_eq!(parsed.max_scan_bytes, Some(limits.max_scan_bytes));
        assert_eq!(parsed.max_versions, Some(limits.max_versions));
        assert_eq!(parsed.max_tokens, Some(limits.max_tokens));
        assert_eq!(parsed.max_candidates, Some(limits.max_candidates));
        assert_eq!(parsed.timeout_ms, Some(limits.timeout.as_millis() as u64));
        assert_eq!(parsed.recall_limit, Some(default_recall_limit()));
    }

    #[test]
    fn recall_limit_and_max_candidates_remain_independent() {
        let baseline = LexicalFallbackLimits::default();

        let recall_limit = 7usize;

        let effective_limit = recall_limit.min(baseline.max_candidates);

        assert_eq!(effective_limit, 7);

        let recall_limit = usize::MAX;

        let effective_limit = recall_limit.min(baseline.max_candidates);

        assert_eq!(effective_limit, baseline.max_candidates);
    }

    #[cfg(unix)]
    #[test]
    fn read_restricted_secret_file_verifies_handle_mode_and_rejects_symlinks_and_dirs() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = TemporaryBrainDirectory::new().unwrap();
        let good = dir.0.join("good.secret");
        fs::write(&good, "canary-secret-value\n").unwrap();
        fs::set_permissions(&good, fs::Permissions::from_mode(0o600)).unwrap();

        let value = read_restricted_secret_file(&good, "--canary-file").unwrap();
        assert_eq!(value, "canary-secret-value");

        // Loose permissions must fail closed.
        let loose = dir.0.join("loose.secret");
        fs::write(&loose, "canary\n").unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_restricted_secret_file(&loose, "--canary-file").is_err());

        // Symlink to a 0600 file must fail closed.
        let link = dir.0.join("link.secret");
        symlink(&good, &link).unwrap();
        assert!(read_restricted_secret_file(&link, "--canary-file").is_err());

        // Directory must fail closed.
        assert!(read_restricted_secret_file(&dir.0, "--canary-file").is_err());
    }

    #[test]
    fn pre_write_revalidation_failure_preserves_preexisting_audit_and_sample_logs() {
        let dir = TemporaryBrainDirectory::new().unwrap();
        let storage_db = TemporaryDatabase::new("prewrite-storage");
        let event_db = TemporaryDatabase::new("prewrite-event");
        let scope = test_scope("prewrite-scope");
        let identity = test_identity(vec![scope.clone()]);

        let mut store = MemoryStore::new(SqliteMemoryStorage::open(storage_db.path()).unwrap());
        write_test_memory(
            &mut store,
            "prewrite-mem",
            "prewrite-claim",
            std::slice::from_ref(&scope),
            &["prewrite-src"],
        );
        drop(store);
        drop(SqliteEventStore::open(event_db.path()).unwrap());

        let output_path = dir.0.join("context.json");
        let mut audit_name = output_path.as_os_str().to_os_string();
        audit_name.push(".activation-audit.jsonl");
        let audit_path = PathBuf::from(audit_name);
        let mut samples_name = output_path.as_os_str().to_os_string();
        samples_name.push(".candidate-samples.jsonl");
        let samples_path = PathBuf::from(samples_name);

        // Seed pre-existing logs from an earlier successful compile run.
        fs::write(&output_path, "{\"prior\":true}\n").unwrap();
        fs::write(&audit_path, "{\"prior_audit\":1}\n").unwrap();
        fs::write(&samples_path, "{\"prior_sample\":1}\n").unwrap();

        // Simulate an authority mismatch on pre-write revalidation.
        let stale_authority = CliAuthoritySnapshot {
            active_forget_fence_cursor: 99,
            required_commit_cursor: 0,
            required_permission_epoch: 0,
            fenced_memory_ids: BTreeSet::new(),
            authority_verified: true,
        };
        let result = revalidate_cli_authority_snapshot(
            storage_db.path(),
            event_db.path(),
            &identity,
            &[],
            &stale_authority,
            &BTreeSet::new(),
        );
        assert!(result.is_err());

        // Pre-existing files must remain untouched when revalidation fails before writes.
        assert_eq!(
            fs::read_to_string(&output_path).unwrap(),
            "{\"prior\":true}\n"
        );
        assert_eq!(
            fs::read_to_string(&audit_path).unwrap(),
            "{\"prior_audit\":1}\n"
        );
        assert_eq!(
            fs::read_to_string(&samples_path).unwrap(),
            "{\"prior_sample\":1}\n"
        );
    }
}
