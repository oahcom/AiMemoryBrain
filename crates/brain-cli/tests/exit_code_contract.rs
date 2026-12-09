use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TestPaths {
    root: PathBuf,
}

impl TestPaths {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "brain-cli-exit-contract-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create test directory");
        Self { root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
}

impl Drop for TestPaths {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn brain() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_brain"))
}

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("event.json")
}

#[test]
fn unknown_verb_exits_one_and_prints_usage() {
    let output = Command::new(brain())
        .arg("unknown-verb")
        .output()
        .expect("run brain");

    assert_eq!(output.status.code(), Some(1));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("usage: brain"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn delivery_failure_does_not_change_success_exit_code() {
    let paths = TestPaths::new();
    let delivery_root = paths.path("not-a-directory");
    let output_path = paths.path("context.json");

    fs::write(&delivery_root, b"blocking ordinary file")
        .expect("create ordinary file as delivery root");

    let output = Command::new(brain())
        .arg("compile")
        .arg("--input")
        .arg(fixture())
        .arg("--out")
        .arg(&output_path)
        .arg("--delivery-root")
        .arg(&delivery_root)
        .output()
        .expect("run brain");

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("delivery failed:"),
        "unexpected stderr: {stderr}"
    );

    assert!(
        output_path.is_file(),
        "successful context output must exist"
    );
    assert!(
        output_path
            .with_file_name("context.json.compiler-status")
            .is_file(),
        "compiler status sidecar must exist"
    );
}
