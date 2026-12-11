//! Regression tests: the #2294 T1 kernel must run on the three production
//! forget paths. Assertions read SQL state directly, so a read-side filter or a
//! later `rebuild` cannot fake a pass.

use crate::authoritative_fence::{AuthoritativeCanonicalFence, CanonicalFenceTargetKind};
use crate::SqliteMemoryStorage;
use memory_domain::{MemoryVersion, OpaqueId, ScopeKind, ScopeRef};
use memory_storage::MemoryStorage;
use rusqlite::params;

const PROBE: &str = "ZZWIREPROBEZZ";
const SCOPE_JSON: &str = r#"[{"scope_id":"s1","scope_kind":"User","namespace_key":"user:s1"}]"#;

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("opaque id")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("s1"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:s1".into(),
    }
}

/// One memory, one committed version whose claim carries [`PROBE`], one FTS doc.
fn seed(store: &mut SqliteMemoryStorage, name: &str) -> (OpaqueId, OpaqueId) {
    let memory_id = id(name);
    let version_id = id(&format!("{name}-v1"));
    let memory_json = format!(
        r#"{{"memory_id":"{name}","memory_kind":"note","scope_refs":{SCOPE_JSON},"current_version_id":"{name}-v1","lifecycle_state":"Active","retention_class":"standard","sensitivity":"normal","created_at":"memory-created-at","updated_at":"memory-updated-at"}}"#
    );
    let version_json = format!(
        r#"{{"memory_version_id":"{name}-v1","memory_id":"{name}","version_number":1,"parent_version_id":null,"created_at":"version-created-at","author_kind":"test","change_reason":"seed reason","claims":[{{"claim_id":"claim-1","subject_ref":"subject-1","predicate":"notes","object_value":"{PROBE} payload","polarity":"positive","epistemic_status":"Observed","confidence":null,"temporal_ref":null,"asserted_at":"now","scope_refs":{SCOPE_JSON},"qualifiers":[],"evidence_refs":[]}}],"entity_refs":[],"relation_refs":[],"source_refs":[],"provenance_refs":[],"content_digest":"digest-fixed","schema_version":"1"}}"#
    );
    store
        .connection
        .execute(
            "INSERT INTO memories(memory_id, scope_json, current_version_id, memory_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                memory_id.as_str(),
                SCOPE_JSON,
                version_id.as_str(),
                memory_json.to_string()
            ],
        )
        .expect("insert memory");
    store
        .connection
        .execute(
            "INSERT INTO versions(version_id, memory_id, version_number, parent_version_id,
                                  scope_json, version_json, commit_sequence)
             VALUES (?1, ?2, 1, NULL, ?3, ?4, 1)",
            params![
                version_id.as_str(),
                memory_id.as_str(),
                SCOPE_JSON,
                version_json.to_string()
            ],
        )
        .expect("insert version");
    store
        .upsert_fts5_entry(memory_id.as_str(), version_id.as_str(), PROBE, &[scope()])
        .expect("index fts5");
    (memory_id, version_id)
}

fn stored(store: &SqliteMemoryStorage, version_id: &OpaqueId) -> MemoryVersion {
    let json: String = store
        .connection
        .query_row(
            "SELECT version_json FROM versions WHERE version_id = ?1",
            params![version_id.as_str()],
            |row| row.get(0),
        )
        .expect("version_json");
    serde_json::from_str(&json).expect("decode MemoryVersion")
}

const COUNTS: &str = "SELECT (SELECT COUNT(*) FROM memories_fts WHERE memories_fts MATCH ?1),
                             (SELECT COUNT(*) FROM fts5_documents WHERE memory_id = ?2)";
const LINEAGE: &str = "SELECT COALESCE(group_concat(
                           version_id || '|' || COALESCE(parent_version_id, '-') || '|' || version_number, ';'), '')
                       FROM versions WHERE memory_id = ?2";

#[test]
fn every_production_forget_path_erases_fts_and_tombstones_payload() {
    for path in ["forget_memory", "forget_version", "authoritative_fence"] {
        let mut store = SqliteMemoryStorage::in_memory().expect("in-memory store");
        let (memory_id, version_id) = seed(&mut store, path);
        let before = stored(&store, &version_id);
        let counts = |store: &SqliteMemoryStorage| -> (i64, i64) {
            store
                .connection
                .query_row(COUNTS, params![PROBE, memory_id.as_str()], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
                .expect("counts")
        };
        let lineage = |store: &SqliteMemoryStorage| -> String {
            store
                .connection
                .query_row(LINEAGE, params![PROBE, memory_id.as_str()], |row| {
                    row.get(0)
                })
                .expect("lineage")
        };
        assert_eq!(
            counts(&store),
            (1, 1),
            "{path}: seed must index one document"
        );
        let lineage_before = lineage(&store);
        store
            .connection
            .execute_batch("CREATE TABLE vector_documents (memory_id TEXT NOT NULL);")
            .expect("create vector index fixture");
        store
            .connection
            .execute(
                "INSERT INTO vector_documents(memory_id) VALUES (?1)",
                params![memory_id.as_str()],
            )
            .expect("seed vector index row");

        match path {
            "forget_memory" => {
                store
                    .forget_memory(&memory_id, "reason", &[scope()])
                    .expect(path);
            }
            "forget_version" => {
                store
                    .forget_version(&memory_id, &version_id, "reason", &[scope()])
                    .expect(path);
            }
            _ => {
                store
                    .apply_authoritative_forget_fence_inner(
                        &AuthoritativeCanonicalFence {
                            target_kind: CanonicalFenceTargetKind::Memory,
                            target_id: memory_id.clone(),
                            memory_id: memory_id.clone(),
                            d_fence_generation: 1,
                            d_commit_cursor: 1,
                            i_permission_epoch: 1,
                            reason_digest: "reason-authoritative".into(),
                        },
                        &[scope()],
                    )
                    .expect(path);
            }
        }

        assert_eq!(
            counts(&store),
            (0, 0),
            "{path}: the probe is still searchable, or fts5_documents rows survived"
        );
        let vector_rows: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM vector_documents", [], |row| {
                row.get(0)
            })
            .expect("count vector index rows");
        assert_eq!(vector_rows, 0, "{path}: vector index row survived forget");
        assert_eq!(
            lineage(&store),
            lineage_before,
            "{path}: version rows, ordering or parent ids changed"
        );

        let expected = MemoryVersion {
            claims: vec![],
            entity_refs: vec![],
            relation_refs: vec![],
            source_refs: vec![],
            provenance_refs: vec![],
            change_reason: "[tombstoned]".to_owned(),
            ..before.clone()
        };
        assert_eq!(
            stored(&store, &version_id),
            expected,
            "{path}: payload not tombstoned, or the tombstone touched identity/content_digest"
        );
    }
}
