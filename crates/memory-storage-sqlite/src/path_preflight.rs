//! Path-level diagnostics for the one physical Brain database (`OD-01-A`).
//!
//! `SqliteMemoryStorage::open` and `SqliteEventStore::open` flatten every
//! rusqlite failure into one port error, which is right for the storage
//! contract but useless to a caller that has to tell "the parent directory is
//! not writable" from "this file is not a database" from "another writer holds
//! the lock". This module keeps those distinctions where rusqlite is already a
//! dependency, without widening the `memory-storage` port.
//!
//! The classification is deliberately conservative on Windows: an ACL denial
//! and a read-only volume both surface as `PermissionDenied` / `SQLITE_CANTOPEN`
//! and are reported as [`SqliteDatabasePathError::FilesystemWriteDenied`].
//! [`SqliteDatabasePathError::ReadOnlyDatabase`] is only reported when SQLite
//! itself answers `SQLITE_READONLY`, which proves the database refused a write
//! but not that the whole volume is read-only.

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, Error as SqliteError, ErrorCode};

/// Busy timeout for the preflight's own `BEGIN IMMEDIATE` probe.
///
/// Deliberately short: the point is to report contention, not to wait it out.
const PREFLIGHT_BUSY_TIMEOUT: Duration = Duration::from_millis(250);

/// Why a path cannot be used as the Brain database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqliteDatabasePathError {
    /// A file could not be created in the database's parent directory.
    ParentDirectoryNotWritable { path: PathBuf },
    /// The path holds bytes SQLite does not accept as a database.
    NotSqliteDatabase { path: PathBuf },
    /// Another connection holds the write lock.
    WriteLockBusy { path: PathBuf },
    /// SQLite refused a write with `SQLITE_READONLY`.
    ReadOnlyDatabase { path: PathBuf },
    /// The filesystem denied the write and the exact cause is not provable.
    FilesystemWriteDenied { path: PathBuf },
    /// Anything else, with the originating message kept verbatim.
    Other { path: PathBuf, message: String },
}

impl std::fmt::Display for SqliteDatabasePathError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ParentDirectoryNotWritable { path } => write!(
                formatter,
                "parent directory is not writable: {}",
                path.display()
            ),
            Self::NotSqliteDatabase { path } => {
                write!(
                    formatter,
                    "path is not a valid SQLite database: {}",
                    path.display()
                )
            }
            Self::WriteLockBusy { path } => write!(
                formatter,
                "SQLite database is locked by another writer: {}",
                path.display()
            ),
            Self::ReadOnlyDatabase { path } => write!(
                formatter,
                "SQLite database rejected a write operation (read-only): {}",
                path.display()
            ),
            Self::FilesystemWriteDenied { path } => write!(
                formatter,
                "filesystem denied write access: {}",
                path.display()
            ),
            Self::Other { path, message } => {
                write!(
                    formatter,
                    "SQLite preflight failed for {}: {message}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for SqliteDatabasePathError {}

/// Proves the path can hold a writable SQLite database, or names why not.
///
/// Creates the database file when it does not exist (and removes it again when
/// the preflight fails), so an adapter opened afterwards sees the same file.
pub fn preflight_database_path(path: impl AsRef<Path>) -> Result<(), SqliteDatabasePathError> {
    let path = path.as_ref();

    // Reject symlinks on the target path and SQLite sidecars before any open
    // or file creation to prevent symlink/TOCTOU redirection.
    for candidate in [
        path.to_path_buf(),
        sidecar(path, "-wal"),
        sidecar(path, "-shm"),
        sidecar(path, "-journal"),
    ] {
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SqliteDatabasePathError::Other {
                    path: candidate,
                    message: "symlink database or sidecar path is not permitted".to_owned(),
                });
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(SqliteDatabasePathError::Other {
                    path: candidate,
                    message: err.to_string(),
                });
            }
        }
    }

    check_parent_writable(path)?;

    // Atomically claim creation only when absent so concurrent callers never
    // delete a database created by another thread or process.
    let created_by_preflight = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(_) => false,
    };

    if let Err(error) = inspect_database(path) {
        if created_by_preflight {
            let _ = fs::remove_file(path);
            let _ = fs::remove_file(sidecar(path, "-wal"));
            let _ = fs::remove_file(sidecar(path, "-shm"));
        }

        return Err(error);
    }

    Ok(())
}

fn inspect_database(path: &Path) -> Result<(), SqliteDatabasePathError> {
    let connection = Connection::open(path).map_err(|error| classify(path, &error))?;

    connection
        .busy_timeout(PREFLIGHT_BUSY_TIMEOUT)
        .map_err(|error| classify(path, &error))?;

    // A file SQLite cannot parse as a database fails here, before any schema
    // batch has a chance to report it as a generic storage error.
    connection
        .query_row("PRAGMA schema_version", [], |row| row.get::<_, i64>(0))
        .map_err(|error| classify(path, &error))?;

    connection
        .execute_batch("BEGIN IMMEDIATE; ROLLBACK;")
        .map_err(|error| classify(path, &error))?;

    Ok(())
}

fn classify(path: &Path, error: &SqliteError) -> SqliteDatabasePathError {
    let SqliteError::SqliteFailure(code, _) = error else {
        return SqliteDatabasePathError::Other {
            path: path.to_path_buf(),
            message: error.to_string(),
        };
    };

    match code.code {
        ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => {
            SqliteDatabasePathError::WriteLockBusy {
                path: path.to_path_buf(),
            }
        }
        ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt => {
            SqliteDatabasePathError::NotSqliteDatabase {
                path: path.to_path_buf(),
            }
        }
        ErrorCode::ReadOnly => SqliteDatabasePathError::ReadOnlyDatabase {
            path: path.to_path_buf(),
        },
        ErrorCode::CannotOpen | ErrorCode::PermissionDenied => {
            SqliteDatabasePathError::FilesystemWriteDenied {
                path: path.to_path_buf(),
            }
        }
        _ => SqliteDatabasePathError::Other {
            path: path.to_path_buf(),
            message: error.to_string(),
        },
    }
}

fn check_parent_writable(path: &Path) -> Result<(), SqliteDatabasePathError> {
    static SEQ: AtomicU64 = AtomicU64::new(0);

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    let probe = parent.join(format!(
        ".brain-sqlite-preflight-{}-{nanos}-{seq}.tmp",
        std::process::id()
    ));

    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);

            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(SqliteDatabasePathError::ParentDirectoryNotWritable {
                path: parent.to_path_buf(),
            })
        }
        Err(error) => Err(SqliteDatabasePathError::Other {
            path: parent.to_path_buf(),
            message: error.to_string(),
        }),
    }
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);

    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirectory(PathBuf);

    impl TempDirectory {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "brain-preflight-{label}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ));
            fs::create_dir_all(&path).expect("create test directory");

            Self(path)
        }

        fn database(&self) -> PathBuf {
            self.0.join("brain.sqlite")
        }
    }

    impl Drop for TempDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_free_path_passes_and_leaves_a_usable_database() {
        let directory = TempDirectory::new("free");
        let database = directory.database();

        preflight_database_path(&database).expect("a fresh path must pass");

        assert!(database.is_file());
        // The probe file is cleaned up, so the directory holds one database.
        let files: Vec<String> = fs::read_dir(&directory.0)
            .expect("read the test directory")
            .map(|entry| entry.expect("directory entry").file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        assert_eq!(files, vec!["brain.sqlite".to_owned()]);
    }

    #[test]
    fn a_write_lock_held_by_another_connection_is_named() {
        let directory = TempDirectory::new("locked");
        let database = directory.database();

        let writer = Connection::open(&database).expect("open the writing connection");
        writer
            .execute_batch("BEGIN IMMEDIATE")
            .expect("take the write lock");

        let outcome = preflight_database_path(&database);

        assert_eq!(
            outcome,
            Err(SqliteDatabasePathError::WriteLockBusy {
                path: database.clone()
            }),
            "a held write lock must not be reported as a generic failure"
        );

        writer.execute_batch("ROLLBACK").expect("release the lock");
    }

    #[test]
    fn a_non_database_file_is_named() {
        let directory = TempDirectory::new("not-a-database");
        let database = directory.database();
        fs::write(&database, b"this is not a SQLite database").expect("write the decoy file");

        assert_eq!(
            preflight_database_path(&database),
            Err(SqliteDatabasePathError::NotSqliteDatabase {
                path: database.clone()
            })
        );
    }

    #[test]
    fn a_missing_parent_directory_is_reported_without_creating_it() {
        let directory = TempDirectory::new("missing-parent");
        let database = directory.0.join("absent").join("brain.sqlite");

        let outcome = preflight_database_path(&database);

        assert!(
            matches!(outcome, Err(SqliteDatabasePathError::Other { .. })),
            "a missing parent is neither a lock nor a format problem: {outcome:?}"
        );
        assert!(!directory.0.join("absent").exists());
    }

    #[test]
    fn sqlite_readonly_maps_to_readonly_database_without_claiming_filesystem() {
        let path = Path::new("brain.sqlite");
        let err = SqliteError::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY),
            None,
        );
        let mapped = classify(path, &err);
        assert_eq!(
            mapped,
            SqliteDatabasePathError::ReadOnlyDatabase {
                path: path.to_path_buf()
            }
        );
        assert_eq!(
            mapped.to_string(),
            "SQLite database rejected a write operation (read-only): brain.sqlite"
        );
    }
}
