use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use memory_storage_sqlite::SqliteMemoryStorage;
use rusqlite::Connection;

struct TestDir {
    root: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "brain-cli-issue31-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create test dir");
        Self { root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn brain_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_brain"))
}

fn fixture_event() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("event.json")
}

#[test]
fn single_wal_read_snapshot_eliminates_multi_table_torn_reads() {
    let dir = TestDir::new("wal-snapshot");
    let db_path = dir.path("brain.sqlite");
    drop(SqliteMemoryStorage::open(&db_path).expect("initialize db"));

    let stop = Arc::new(AtomicBool::new(false));
    let writer_stop = Arc::clone(&stop);
    let writer_path = db_path.clone();

    // Writer advances both authority tables atomically in lockstep (gen == commit).
    let writer = std::thread::spawn(move || {
        let conn = Connection::open(&writer_path).expect("open writer");
        conn.execute_batch("PRAGMA busy_timeout = 5000;").unwrap();
        for step in 1_i64..=200 {
            let tx = conn.unchecked_transaction().unwrap();
            tx.execute(
                "UPDATE canonical_authority_watermarks
                 SET max_d_fence_generation = ?1, max_i_permission_epoch = ?1
                 WHERE singleton = 1",
                [step],
            )
            .unwrap();
            tx.execute(
                "UPDATE canonical_commit_authority
                 SET max_d_commit_cursor = ?1
                 WHERE singleton = 1",
                [step],
            )
            .unwrap();
            tx.commit().unwrap();
        }
        writer_stop.store(true, Ordering::Release);
    });

    let mut readers = Vec::new();
    for _ in 0..4 {
        let reader_stop = Arc::clone(&stop);
        let reader_path = db_path.clone();
        readers.push(std::thread::spawn(move || {
            let storage = SqliteMemoryStorage::open_read_only(&reader_path).expect("open ro");
            while !reader_stop.load(Ordering::Acquire) {
                let (fence_gen, epoch, commit_cursor) = storage
                    .with_read_snapshot(|s| {
                        let w = s.canonical_authority_watermarks().unwrap();
                        let c = s.canonical_commit_cursor().unwrap();
                        (w.max_d_fence_generation, w.max_i_permission_epoch, c)
                    })
                    .expect("snapshot read");
                assert_eq!(
                    fence_gen, commit_cursor,
                    "torn read across authority tables: fence_gen={fence_gen}, commit_cursor={commit_cursor}"
                );
                assert_eq!(
                    epoch, commit_cursor,
                    "torn read across epoch/commit: epoch={epoch}, commit_cursor={commit_cursor}"
                );
            }
        }));
    }

    writer.join().expect("writer finished");
    for r in readers {
        r.join().expect("reader saw zero torn reads");
    }
}

#[test]
fn compile_ignores_untrusted_cwd_recall_config_and_persists_atomically() {
    let dir = TestDir::new("atomic-cwd");
    let untrusted_cwd = dir.path("cwd");
    fs::create_dir_all(&untrusted_cwd).unwrap();
    // Place an intentionally malformed recall-limits.conf in CWD; if CWD
    // auto-discovery were still active, `brain compile` would fail to parse it.
    fs::write(
        untrusted_cwd.join("recall-limits.conf"),
        "max_scan_bytes = INVALID_INJECTED_VALUE\n",
    )
    .unwrap();

    let out_dir = dir.path("out");
    fs::create_dir_all(&out_dir).unwrap();
    let out_path = out_dir.join("context.json");

    let output = Command::new(brain_bin())
        .current_dir(&untrusted_cwd)
        .args([
            "compile",
            "--input",
            fixture_event().to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
        ])
        .output()
        .expect("run brain compile");

    assert_eq!(
        output.status.code(),
        Some(0),
        "compile must ignore untrusted CWD config; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Verify all 4 artifacts exist and no `.tmp-*` scratch files remain.
    assert!(out_path.is_file());
    assert!(out_dir.join("context.json.compiler-status").is_file());
    assert!(out_dir
        .join("context.json.activation-audit.jsonl")
        .is_file());
    assert!(out_dir
        .join("context.json.candidate-samples.jsonl")
        .is_file());

    let leftover_tmps: Vec<_> = fs::read_dir(&out_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(".tmp-"))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "atomic persistence must leave zero temporary files: {leftover_tmps:?}"
    );

    // Primary output must be valid JSON.
    let parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&out_path).unwrap()).expect("valid JSON output");
    assert!(parsed.is_object());
}

#[cfg(unix)]
#[test]
fn forget_t2_canary_file_enforces_0600_and_rejects_symlinks() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = TestDir::new("canary-file");
    let store_path = dir.path("store.sqlite");
    drop(SqliteMemoryStorage::open(&store_path).unwrap());

    // World-readable 0644 canary file must be rejected fail-closed.
    let loose_canary = dir.path("canary-loose.txt");
    fs::write(&loose_canary, "secret-canary\n").unwrap();
    fs::set_permissions(&loose_canary, fs::Permissions::from_mode(0o644)).unwrap();

    let out_loose = Command::new(brain_bin())
        .args([
            "forget-t2",
            "--store",
            store_path.to_str().unwrap(),
            "--forget",
            "mem-1",
            "--canary-file",
            loose_canary.to_str().unwrap(),
        ])
        .output()
        .expect("run forget-t2 with loose canary file");
    assert_ne!(out_loose.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&out_loose.stderr).contains("0600"),
        "stderr: {}",
        String::from_utf8_lossy(&out_loose.stderr)
    );

    // Symlink canary file must be rejected fail-closed.
    let secret_target = dir.path("canary-0600.txt");
    fs::write(&secret_target, "secret-canary\n").unwrap();
    fs::set_permissions(&secret_target, fs::Permissions::from_mode(0o600)).unwrap();
    let link_canary = dir.path("canary-link.txt");
    symlink(&secret_target, &link_canary).unwrap();

    let out_link = Command::new(brain_bin())
        .args([
            "forget-t2",
            "--store",
            store_path.to_str().unwrap(),
            "--forget",
            "mem-1",
            "--canary-file",
            link_canary.to_str().unwrap(),
        ])
        .output()
        .expect("run forget-t2 with symlink canary file");
    assert_ne!(out_link.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&out_link.stderr).contains("symlink"),
        "stderr: {}",
        String::from_utf8_lossy(&out_link.stderr)
    );
}
