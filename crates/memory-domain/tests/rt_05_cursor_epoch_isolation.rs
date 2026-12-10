//! RT-05 (type-identity half): the four L0 cursor/epoch domains are pairwise
//! incomparable, unaddable and unconvertible, and none of them is `Default`.
//!
//! The negative cases are real compilations: each snippet is handed to `rustc`
//! against the just-built `memory_domain` rlib, and the test fails if the
//! snippet compiles.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

/// Every directory under the target tree that holds `.rlib`/`.rmeta` output.
///
/// The workspace build layout is not assumed: the directories are discovered
/// instead of hard-coding `target/debug/deps`.
fn artifact_dirs() -> &'static [PathBuf] {
    static DIRS: OnceLock<Vec<PathBuf>> = OnceLock::new();

    DIRS.get_or_init(|| {
        let root = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::current_exe().ok().and_then(|exe| {
                    exe.ancestors()
                        .find(|path| {
                            matches!(
                                path.file_name().and_then(|name| name.to_str()),
                                Some("debug" | "release")
                            )
                        })
                        .and_then(Path::parent)
                        .map(Path::to_path_buf)
                })
            })
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
        let mut found = Vec::new();
        let mut stack = vec![root];

        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut has_artifact = false;
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|ext| {
                    ext == "rlib" || ext == "dll" || ext == "so" || ext == "dylib"
                }) {
                    has_artifact = true;
                }
            }
            if has_artifact {
                found.push(dir);
            }
        }

        found
    })
}

/// A single directory holding every `.rlib`/`.rmeta` the workspace produced.
///
/// `rustc` resolves transitive dependencies (`serde`, `serde_derive`, ...)
/// through one search path, so the artifacts are staged together once.
fn staging_dir() -> &'static PathBuf {
    static STAGING: OnceLock<PathBuf> = OnceLock::new();

    STAGING.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("rt05-libs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create staging dir");

        let mut sources: Vec<PathBuf> = artifact_dirs()
            .iter()
            .flat_map(|dir| std::fs::read_dir(dir).into_iter().flatten().flatten())
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension().is_some_and(|ext| {
                    ext == "rlib" || ext == "rmeta" || ext == "dll" || ext == "so" || ext == "dylib"
                })
            })
            .collect();
        sources.sort();

        // Exactly one `memory_domain` rlib may be on the search path, otherwise
        // rustc reports ambiguous candidates. Pick the most recently built rlib
        // so shared CARGO_TARGET_DIR across worktrees always tests the current build.
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let domain_rlibs: Vec<&PathBuf> = sources
            .iter()
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.starts_with("libmemory_domain-") && name.ends_with(".rlib")
                    })
            })
            .collect();
        let matching_worktree: Vec<&PathBuf> = domain_rlibs
            .iter()
            .copied()
            .filter(|path| {
                let depfile = path.with_extension("d");
                std::fs::read_to_string(&depfile)
                    .map(|content| content.contains(manifest_dir))
                    .unwrap_or(false)
            })
            .collect();
        let candidates = if matching_worktree.is_empty() {
            domain_rlibs
        } else {
            matching_worktree
        };
        let own = candidates
            .into_iter()
            .max_by_key(|path| {
                std::fs::metadata(path)
                    .and_then(|meta| meta.modified())
                    .ok()
            })
            .cloned();

        for source in sources {
            let name = source
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            let is_own = name.starts_with("libmemory_domain-");
            if is_own && Some(&source) != own.as_ref() {
                continue;
            }
            let dest = dir.join(name);
            if dest.exists() {
                continue;
            }
            #[cfg(unix)]
            {
                if std::os::unix::fs::symlink(&source, &dest).is_err() {
                    let _ = std::fs::copy(&source, &dest);
                }
            }
            #[cfg(not(unix))]
            {
                let _ = std::fs::copy(&source, &dest);
            }
        }

        dir
    })
}

fn compile(source: &str) -> Result<(), String> {
    static SEQ: AtomicUsize = AtomicUsize::new(0);

    let dir = std::env::temp_dir().join(format!(
        "rt05-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let source_path = dir.join("snippet.rs");
    std::fs::write(
        &source_path,
        format!("extern crate memory_domain;\n{source}"),
    )
    .expect("write snippet");

    let output = Command::new(std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned()))
        .arg("--edition=2018")
        .arg("--crate-type=lib")
        .arg("--emit=metadata")
        .arg("-L")
        .arg(staging_dir())
        .arg("-o")
        .arg(dir.join("snippet.rmeta"))
        .arg(&source_path)
        .output()
        .expect("run rustc");

    let _ = std::fs::remove_dir_all(&dir);

    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

fn rejects(source: &str) {
    assert!(
        compile(source).is_err(),
        "snippet must not compile but did:\n{source}"
    );
}

fn accepts(source: &str) {
    if let Err(stderr) = compile(source) {
        panic!("snippet must compile but did not:\n{source}\n{stderr}");
    }
}

const DOMAINS: [&str; 4] = [
    "PermissionEpoch",
    "ForgetFenceCursor",
    "CanonicalCommitCursor",
    "LifecycleEventCursor",
];

#[test]
fn harness_rejects_a_broken_snippet_and_accepts_a_valid_one() {
    // Guards the harness itself: a green suite must not mean "rustc never ran".
    accepts(
        "use memory_domain::PermissionEpoch;\npub fn f(a: PermissionEpoch) -> u64 { a.value() }\n",
    );
    rejects("pub fn f() -> u64 { this_symbol_does_not_exist() }\n");
}

#[test]
fn four_domains_are_pairwise_incomparable_unaddable_and_unconvertible() {
    let mut pairs = 0;
    for (index, left) in DOMAINS.iter().enumerate() {
        for right in DOMAINS.iter().skip(index + 1) {
            pairs += 1;
            rejects(&format!(
                "use memory_domain::{{{left}, {right}}};\n\
                 pub fn check(x: {left}, y: {right}) {{\n\
                     let _ = x == y;\n\
                 }}\n"
            ));
            rejects(&format!(
                "use memory_domain::{{{left}, {right}}};\n\
                 pub fn check(x: {left}, y: {right}) {{\n\
                     let _ = x < y;\n\
                 }}\n"
            ));
            rejects(&format!(
                "use memory_domain::{{{left}, {right}}};\n\
                 pub fn check(x: {left}, y: {right}) {{\n\
                     let _ = x + y;\n\
                 }}\n"
            ));
            rejects(&format!(
                "use memory_domain::{{{left}, {right}}};\n\
                 pub fn check(x: {left}, y: {right}) {{\n\
                     let _ = {left}::from(y);\n\
                 }}\n"
            ));
            rejects(&format!(
                "use memory_domain::{{{left}, {right}}};\n\
                 pub fn check(x: {left}, y: {right}) {{\n\
                     let _ = {right}::from(x);\n\
                 }}\n"
            ));
        }
    }
    assert_eq!(pairs, 6, "four domains must yield six unordered pairs");
}

#[test]
fn same_domain_operations_remain_available() {
    accepts(
        "use memory_domain::CanonicalCommitCursor;\n\
         pub fn check(x: CanonicalCommitCursor, y: CanonicalCommitCursor) -> bool {\n\
             x.value() == y.value() && x.cmp_same_partition(y).is_lt() && x == y\n\
         }\n",
    );
    rejects(
        "use memory_domain::CanonicalCommitCursor;\n\
         pub fn check(x: CanonicalCommitCursor, y: CanonicalCommitCursor) -> bool {\n\
             x < y\n\
         }\n",
    );
}

#[test]
fn no_cursor_or_epoch_is_default_constructible() {
    for domain in DOMAINS {
        rejects(&format!(
            "use memory_domain::{domain};\n\
             pub fn check() -> {domain} {{ {domain}::default() }}\n"
        ));
    }
}

#[test]
fn no_cross_domain_max_or_min_synthesis() {
    for (index, left) in DOMAINS.iter().enumerate() {
        for right in DOMAINS.iter().skip(index + 1) {
            rejects(&format!(
                "use memory_domain::{{{left}, {right}}};\n\
                 pub fn check(x: {left}, y: {right}) {{\n\
                     let _ = {left}::max(x, y);\n\
                 }}\n"
            ));
            rejects(&format!(
                "use memory_domain::{{{left}, {right}}};\n\
                 pub fn check(x: {left}, y: {right}) {{\n\
                     let _ = {left}::min(x, y);\n\
                 }}\n"
            ));
        }
    }
}

#[test]
fn index_generation_is_not_a_canonical_commit_cursor() {
    rejects(
        "use memory_domain::CanonicalCommitCursor;\n\
         pub fn check(generation: u64) -> CanonicalCommitCursor { generation }\n",
    );
    rejects(
        "use memory_domain::CanonicalCommitCursor;\n\
         pub fn check(generation: u64) -> CanonicalCommitCursor { CanonicalCommitCursor::from(generation) }\n",
    );
}
