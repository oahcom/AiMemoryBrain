use std::ffi::{c_char, CStr};
use std::path::PathBuf;
use std::process::Command;

// `memory-storage-sqlite` links the bundled SQLite C library via `libsqlite3-sys`.
// Querying `sqlite3_libversion()` returns the exact runtime SQLite version string
// linked into this process without modifying production crate APIs.
extern "C" {
    fn sqlite3_libversion() -> *const c_char;
}

/// Environment variable supplying an optional provider model ID for calibration
/// runs that exercise `ModelProfile` or provider-specific replay.
pub const MODEL_ID_ENV: &str = "AIMB_MODEL_ID";

/// Environment variable supplying an optional immutable provider model revision.
pub const MODEL_REVISION_ENV: &str = "AIMB_MODEL_REVISION";

/// Best-effort description of the environment in which a calibration run executes.
///
/// Fields that cannot be detected are represented by `None` or a conservative
/// fallback value. This fingerprint is diagnostic metadata, not a host attestation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentFingerprint {
    pub os: String,
    pub arch: String,
    pub cpu_count: Option<usize>,
    pub rustc_version: Option<String>,
    pub sqlite_version: Option<String>,
    pub model_id: Option<String>,
    pub model_revision: Option<String>,
    pub target_dir: PathBuf,
    pub profile: String,
}

/// Returns the version string of the linked SQLite runtime library.
pub fn linked_sqlite_version() -> Option<String> {
    // SAFETY: `sqlite3_libversion()` takes no arguments, has no preconditions,
    // and returns a pointer to a static null-terminated ASCII version string
    // owned by the linked SQLite library.
    let ptr = unsafe { sqlite3_libversion() };
    if ptr.is_null() {
        return None;
    }

    // SAFETY: `ptr` is non-null and guaranteed by SQLite's C API contract to
    // point to a valid null-terminated string with `'static` lifetime.
    let c_str = unsafe { CStr::from_ptr(ptr) };
    c_str
        .to_str()
        .ok()
        .map(str::trim)
        .filter(|version| !version.is_empty())
        .map(str::to_owned)
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Captures available environment metadata without making capture failures fatal.
pub fn capture() -> EnvironmentFingerprint {
    capture_with_model(
        non_empty_env(MODEL_ID_ENV),
        non_empty_env(MODEL_REVISION_ENV),
    )
}

/// Captures environment metadata with explicit optional provider model ID and revision.
pub fn capture_with_model(
    model_id: Option<String>,
    model_revision: Option<String>,
) -> EnvironmentFingerprint {
    let cpu_count = std::thread::available_parallelism().ok().map(usize::from);

    let rustc_version = Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|version| version.trim().to_owned())
        .filter(|version| !version.is_empty());

    let sqlite_version = linked_sqlite_version();

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target"));

    let profile = std::env::var("PROFILE")
        .ok()
        .or_else(|| option_env!("PROFILE").map(str::to_owned))
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "unknown".to_owned());

    EnvironmentFingerprint {
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        cpu_count,
        rustc_version,
        sqlite_version,
        model_id: model_id
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()),
        model_revision: model_revision
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()),
        target_dir,
        profile,
    }
}
