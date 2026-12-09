use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("brain-cli-{name}-{}-{id}", std::process::id()));

        fs::create_dir_all(&path).expect("create temporary test directory");

        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("event.json")
}

fn run_brain(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brain"))
        .args(args)
        .output()
        .expect("run brain CLI")
}

fn assert_no_output_files(out: &Path) {
    let sidecar = PathBuf::from(format!("{}.compiler-status", out.display()));

    assert!(
        !out.exists(),
        "--out file must not be created before recall-partition rejection"
    );

    assert!(
        !sidecar.exists(),
        "compiler-status sidecar must not be created before recall-partition rejection"
    );
}

/// Guards that the explicitly supplied recall-partition flag is rejected
/// before compilation, returns zero candidates, and creates no output artifacts.
#[test]
fn recall_partition_flag_is_refused_and_yields_no_candidates() {
    let temp = TempDir::new("recall-partition-refused");
    let out = temp.path().join("context.json");
    let fixture = fixture();

    let output = run_brain(&[
        "compile",
        "--input",
        fixture.to_str().expect("fixture path is UTF-8"),
        "--out",
        out.to_str().expect("output path is UTF-8"),
        "--recall-partition",
        "brain-cli:stage-1-global",
    ]);

    assert_eq!(
        output.status.code(),
        Some(1),
        "unsupported recall-partition must exit with status 1"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    let expected_message = "brain: --recall-partition is no longer supported: production recall is lexical and FTS5 is not an admission input";

    assert!(
        stderr.contains(expected_message),
        "stderr must contain the exact unsupported-flag rejection message; got: {stderr}"
    );

    assert!(
        output.stdout.is_empty(),
        "stdout must be completely empty: this is the evidence that recall returns zero candidates"
    );

    assert_no_output_files(&out);

    assert!(
        !stderr.contains("\"candidates\""),
        "rejection error must not contain FTS5 candidate JSON or any candidates field; got: {stderr}"
    );
}

/// Guards that consuming --recall-partition as the --input value still fails
/// closed: parameter ordering must never allow FTS5 candidates to be returned.
#[test]
fn recall_partition_swallowed_as_input_value_also_yields_no_candidates() {
    let temp = TempDir::new("recall-partition-swallowed");
    let out = temp.path().join("context.json");

    // This argument combination does not enter the --recall-partition guard:
    // --input consumes that token as its value. It must nevertheless fail closed.
    // This test pins the invariant that no parameter ordering can make FTS5
    // participate in returned candidates, rather than pinning one guard branch.
    let output = run_brain(&[
        "compile",
        "--out",
        out.to_str().expect("output path is UTF-8"),
        "--input",
        "--recall-partition",
    ]);

    assert_eq!(
        output.status.code(),
        Some(1),
        "a swallowed recall-partition token must still fail with status 1"
    );

    assert!(
        output.stdout.is_empty(),
        "stdout must be completely empty: this is the evidence that recall returns zero candidates"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        stderr.starts_with("brain: ") && !stderr.trim().is_empty(),
        "stderr must contain an explicit brain CLI error rather than silently succeeding; got: {stderr}"
    );

    assert_no_output_files(&out);
}
