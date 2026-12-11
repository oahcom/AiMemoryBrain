//! Real-compilation probe harness shared by the RT-04 and RT-17 tests.
//!
//! A negative case here is a snippet handed to `rustc` against the workspace's
//! just-built rlibs. The test fails if the snippet compiles, so "the type is
//! unforgeable" is proven by the compiler, not by a comment.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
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
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"))
}

/// The Cargo profile directory (`target/debug` or `target/release`).
fn profile_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| {
            exe.ancestors()
                .find(|path| {
                    matches!(
                        path.file_name().and_then(|name| name.to_str()),
                        Some("debug" | "release")
                    )
                })
                .map(Path::to_path_buf)
        })
        .unwrap_or_else(|| {
            target_dir().join(if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            })
        })
}

fn artifact_dirs() -> &'static [PathBuf] {
    static DIRS: OnceLock<Vec<PathBuf>> = OnceLock::new();

    DIRS.get_or_init(|| {
        let root = target_dir();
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
                    matches!(
                        ext.to_str(),
                        Some("rlib" | "rmeta" | "dll" | "so" | "dylib")
                    )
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

/// One directory holding every rlib the workspace produced.
///
/// Rustc resolves a crate's transitive dependencies by exact metadata hash, so
/// every rlib is copied (several feature variants may share a crate name) and
/// only the `--extern` roots are pinned by path.
fn staging_dir() -> &'static PathBuf {
    static STAGING: OnceLock<PathBuf> = OnceLock::new();

    STAGING.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("rt-probe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create staging dir");

        for source in artifact_dirs()
            .iter()
            .flat_map(|dir| std::fs::read_dir(dir).into_iter().flatten().flatten())
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension().is_some_and(|ext| {
                    matches!(
                        ext.to_str(),
                        Some("rlib" | "rmeta" | "dll" | "so" | "dylib")
                    )
                })
            })
        {
            let target = dir.join(source.file_name().expect("rlib file name"));
            let _ = std::fs::copy(&source, target);
        }

        dir
    })
}

/// Returns the dependency fingerprint recorded by this integration-test
/// target for `krate`.
///
/// Cargo stores the fingerprint in `deps[*][3]` as a u64. The corresponding
/// `fingerprint/lib-<crate>` file contains the same value as 16 hexadecimal
/// characters representing the bytes in big-endian order.
fn expected_fingerprint(krate: &str) -> Result<u64, String> {
    let exe = std::env::current_exe()
        .map_err(|error| format!("resolve current test executable: {error}"))?;
    let variant_dir = exe
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| format!("unexpected test executable path: {}", exe.display()))?;

    let stem = exe
        .file_stem()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("invalid test executable name: {}", exe.display()))?;

    let (target_name, hash_suffix) = stem
        .rsplit_once('-')
        .ok_or_else(|| format!("test executable has no Cargo hash suffix: {stem}"))?;

    if hash_suffix.len() != 16 || !hash_suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!(
            "unexpected Cargo hash suffix in test executable name: {stem}"
        ));
    }

    let fingerprint_file = variant_dir
        .join("fingerprint")
        .join(format!("test-integration-test-{target_name}.json"));

    let contents = std::fs::read_to_string(&fingerprint_file).map_err(|error| {
        format!(
            "read test-target fingerprint {}: {error}",
            fingerprint_file.display()
        )
    })?;

    let json: serde_json::Value = serde_json::from_str(&contents).map_err(|error| {
        format!(
            "parse test-target fingerprint {}: {error}",
            fingerprint_file.display()
        )
    })?;

    let deps = json
        .get("deps")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            format!(
                "test-target fingerprint has no deps array: {}",
                fingerprint_file.display()
            )
        })?;

    // A self dev-dependency can appear more than once. Identical repeated
    // entries represent the same dependency and must not create ambiguity.
    let mut hashes = BTreeSet::new();

    for dep in deps {
        let Some(fields) = dep.as_array() else {
            continue;
        };
        let Some(name) = fields.get(1).and_then(serde_json::Value::as_str) else {
            continue;
        };
        if name != krate {
            continue;
        }

        let hash = fields
            .get(3)
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| {
                format!(
                    "dependency `{krate}` has no valid fingerprint in {}",
                    fingerprint_file.display()
                )
            })?;
        hashes.insert(hash);
    }

    match hashes.len() {
        1 => Ok(*hashes.iter().next().expect("one fingerprint")),
        0 => Err(format!(
            "test target does not declare direct dependency `{krate}`: {}",
            fingerprint_file.display()
        )),
        _ => Err(format!(
            "test target declares conflicting fingerprints for `{krate}`: {hashes:?}"
        )),
    }
}

/// Decodes Cargo's 16-character fingerprint file representation.
fn read_fingerprint(path: &Path) -> Option<u64> {
    let text = std::fs::read_to_string(path).ok()?;
    let text = text.trim();
    if text.len() != 16 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }

    let mut bytes = [0_u8; 8];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok()?;
    }

    Some(u64::from_le_bytes(bytes))
}

/// Resolves exactly one rlib variant matching the current test target's
/// dependency fingerprint. Variants without an rlib are never candidates.
fn rlib_for(krate: &str) -> Result<PathBuf, String> {
    let expected = expected_fingerprint(krate)?;
    let build_dir = profile_dir().join("build");

    // Cargo package directories can use either spelling. Crate identifiers
    // themselves use underscores, including for packages such as serde_json.
    let mut package_names = vec![krate.to_owned()];
    let alternate = if krate.contains('_') {
        krate.replace('_', "-")
    } else {
        krate.replace('-', "_")
    };
    if alternate != krate {
        package_names.push(alternate);
    }
    package_names.sort();
    package_names.dedup();

    let mut candidates = Vec::new();
    let mut diagnostics = Vec::new();

    for package_name in package_names {
        let package_dir = build_dir.join(&package_name);
        let Ok(variants) = std::fs::read_dir(&package_dir) else {
            continue;
        };

        for variant in variants.flatten().map(|entry| entry.path()) {
            if !variant.is_dir() {
                continue;
            }

            let fingerprint_dir = variant.join("fingerprint");
            let fingerprint_path = fingerprint_dir.join(format!("lib-{krate}"));
            let variant_fingerprint = read_fingerprint(&fingerprint_path);

            let fingerprint_json = fingerprint_dir.join(format!("lib-{krate}.json"));
            let features = std::fs::read_to_string(&fingerprint_json)
                .ok()
                .and_then(|contents| serde_json::from_str::<serde_json::Value>(&contents).ok())
                .and_then(|json| {
                    json.get("features")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "<unavailable>".to_owned());

            let out_dir = variant.join("out");
            let prefix = format!("lib{krate}-");
            let mut rlibs: Vec<PathBuf> = std::fs::read_dir(&out_dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".rlib"))
                })
                .collect();
            rlibs.sort();

            if rlibs.is_empty() {
                diagnostics.push(format!(
                    "  variant={} features={features:?} fingerprint={:?} rlib=<none>",
                    variant.display(),
                    variant_fingerprint
                ));
                continue;
            }

            for rlib in rlibs {
                let metadata = std::fs::metadata(&rlib).ok();
                let modified = metadata
                    .as_ref()
                    .and_then(|meta| meta.modified().ok())
                    .map(|time| format!("{time:?}"))
                    .unwrap_or_else(|| "<unavailable>".to_owned());
                let size = metadata
                    .as_ref()
                    .map(|meta| meta.len().to_string())
                    .unwrap_or_else(|| "<unavailable>".to_owned());

                diagnostics.push(format!(
                    "  variant={} rlib={} features={features:?} fingerprint={:?} mtime={modified} size={size}",
                    variant.display(),
                    rlib.display(),
                    variant_fingerprint
                ));

                if variant_fingerprint == Some(expected) {
                    candidates.push(rlib);
                }
            }
        }
    }

    match candidates.len() {
        1 => Ok(candidates.pop().expect("one matching rlib")),
        count => Err(format!(
            "expected exactly one rlib for `{krate}` with test-target fingerprint \
             {expected} (0x{expected:016x}), found {count}; all inspected variants:\n{}",
            if diagnostics.is_empty() {
                "  <no package variants found>".to_owned()
            } else {
                diagnostics.join("\n")
            }
        )),
    }
}

/// Compiles `source` with `externs` injected as `--extern` roots.
pub fn compile(source: &str, externs: &[&str]) -> Result<(), String> {
    static SEQ: AtomicUsize = AtomicUsize::new(0);

    let dir = std::env::temp_dir().join(format!(
        "rt-probe-src-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let source_path = dir.join("snippet.rs");
    std::fs::write(&source_path, source).expect("write snippet");

    let mut command = Command::new(std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned()));
    command
        .arg("--edition=2021")
        .arg("--crate-type=lib")
        .arg("--emit=metadata")
        .arg("-L")
        .arg(staging_dir());

    for krate in externs {
        match rlib_for(krate) {
            Ok(path) => {
                command
                    .arg("--extern")
                    .arg(format!("{krate}={}", path.display()));
            }
            Err(error) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(error);
            }
        }
    }

    let output = command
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

pub fn rejects(source: &str, externs: &[&str]) {
    assert!(
        compile(source, externs).is_err(),
        "snippet must not compile but did:\n{source}"
    );
}

pub fn accepts(source: &str, externs: &[&str]) {
    if let Err(stderr) = compile(source, externs) {
        panic!("snippet must compile but did not:\n{source}\n{stderr}");
    }
}

/// Guards the harness itself: a green probe suite must not mean `rustc` never
/// ran, so every suite asserts one positive and one negative snippet first.
pub fn self_check(externs: &[&str]) {
    accepts("pub fn ok() -> u64 { 1 }\n", externs);
    rejects("pub fn broken() -> u64 { missing_symbol() }\n", externs);
}
