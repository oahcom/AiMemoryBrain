//! The CLI must name a database another writer holds, not report a generic
//! storage failure.
//!
//! The lock is a real SQLite write transaction held by this test process, not a
//! file-handle trick: on Windows an open handle says nothing about SQLite's own
//! locking protocol.

use memory_storage_sqlite::SqliteMemoryStorage;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "brain-sqlite-preflight-{}-{id}",
            std::process::id()
        ));

        fs::create_dir_all(&path).expect("create test directory");

        Self(path)
    }

    fn fixture() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join("event.json")
    }

    fn database(&self) -> PathBuf {
        self.0.join("brain.sqlite")
    }

    fn output(&self) -> PathBuf {
        self.0.join("context.json")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn execute(
    input: &std::path::Path,
    output: &std::path::Path,
    database: &std::path::Path,
) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brain"))
        .arg("compile")
        .arg("--input")
        .arg(input)
        .arg("--out")
        .arg(output)
        .arg("--event-store")
        .arg(database)
        .output()
        .expect("spawn brain CLI")
}

#[test]
fn a_database_held_by_another_writer_is_named_in_the_error() {
    let directory = TestDirectory::new();
    let database = directory.database();

    let mut writer = SqliteMemoryStorage::open(&database).expect("open the writing storage");
    let held = writer.begin_write().expect("hold the SQLite write lock");

    let result = execute(&TestDirectory::fixture(), &directory.output(), &database);

    drop(held);

    assert_ne!(
        result.status.code(),
        Some(0),
        "a locked database must not compile"
    );

    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("SQLite database is locked by another writer"),
        "stderr must name the lock, not a generic storage failure:\n{stderr}"
    );
    assert!(
        !directory.output().exists(),
        "a refused preflight must not write a ContextSnapshot"
    );
}
