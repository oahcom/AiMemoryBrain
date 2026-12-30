use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use memory_domain::OpaqueId;
use memory_event_store::publication_fence::{FenceSignatureVerifier, FenceVerificationError};
use memory_event_store::validate_identifier_str;
use memory_storage_sqlite::uow::SqliteUnitOfWork;
use memory_storage_sqlite::{AntiRollbackAnchor, AuthoritativeCanonicalFence, SqliteMemoryStorage};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};

static RESTORE_STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn remove_db_and_sidecars(path: &Path) {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut candidate = path.as_os_str().to_os_string();
        candidate.push(suffix);
        let _ = fs::remove_file(PathBuf::from(candidate));
    }
}

fn remove_live_sidecars(live: &Path) -> Result<(), std::io::Error> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut candidate = live.as_os_str().to_os_string();
        candidate.push(suffix);
        match fs::remove_file(PathBuf::from(candidate)) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn checkpoint_live_before_replace(live: &Path) -> Result<(), AuthoritativeFenceError> {
    match fs::symlink_metadata(live) {
        Ok(metadata) => {
            if !metadata.file_type().is_file() {
                let kind = if metadata.file_type().is_dir() {
                    std::io::ErrorKind::IsADirectory
                } else {
                    std::io::ErrorKind::InvalidInput
                };
                return Err(AuthoritativeFenceError::Io(std::io::Error::new(
                    kind,
                    "live restore target is not a regular file",
                )));
            }

            let live_conn = Connection::open_with_flags(
                live,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            live_conn.busy_timeout(std::time::Duration::ZERO)?;
            let (busy, log_frames, checkpointed_frames): (i64, i64, i64) =
                live_conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?;
            if busy != 0 || (log_frames > 0 && checkpointed_frames < log_frames) {
                let _ = live_conn.close();
                return Err(AuthoritativeFenceError::Integrity(format!(
                    "live wal_checkpoint(TRUNCATE) incomplete before replacement: busy={busy} log={log_frames} checkpointed={checkpointed_frames}"
                )));
            }
            live_conn.close().map_err(|(_, error)| error)?;
            fs::File::open(live)?.sync_all()?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn activate_staged_restore(
    stage: &Path,
    live: &Path,
    parent: &Path,
) -> Result<(), AuthoritativeFenceError> {
    if let Err(error) = checkpoint_live_before_replace(live) {
        remove_db_and_sidecars(stage);
        return Err(error);
    }

    if let Err(error) = remove_live_sidecars(live) {
        remove_db_and_sidecars(stage);
        return Err(error.into());
    }

    if let Err(error) = fs::rename(stage, live) {
        remove_db_and_sidecars(stage);
        return Err(error.into());
    }

    #[cfg(unix)]
    {
        fs::File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }

    Ok(())
}

#[derive(Debug)]
pub enum AuthoritativeFenceError {
    Sqlite(rusqlite::Error),
    Io(std::io::Error),
    InvalidProjection(&'static str),
    AuthorityConflict(&'static str),
    AuthorityRegression(&'static str),
    NonAuthoritativeIssuer(&'static str),
    StaleProjection(&'static str),
    InvalidScope(i64),
    MissingSchema(&'static str),
    Integrity(String),
}

impl From<rusqlite::Error> for AuthoritativeFenceError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(value)
    }
}

impl From<std::io::Error> for AuthoritativeFenceError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl fmt::Display for AuthoritativeFenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "SQLite error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::InvalidProjection(s) => write!(f, "invalid projection: {s}"),
            Self::AuthorityConflict(s) => write!(f, "authority conflict: {s}"),
            Self::AuthorityRegression(s) => write!(f, "authority regression: {s}"),
            Self::NonAuthoritativeIssuer(s) => {
                write!(f, "non-authoritative issuer: {s}")
            }
            Self::StaleProjection(s) => write!(f, "stale projection: {s}"),
            Self::InvalidScope(id) => write!(f, "invalid scope id: {id}"),
            Self::MissingSchema(s) => write!(f, "missing or invalid schema: {s}"),
            Self::Integrity(s) => write!(f, "integrity check failed: {s}"),
        }
    }
}

impl std::error::Error for AuthoritativeFenceError {}

/// The only principal allowed to issue logical Fence/Cursor values.
///
/// Storage persists and validates these values; it never derives or advances
/// them (storage-physical-consistency-contract L194, L195, L198, L297, L288).
pub const D_AUTHORITY_ISSUER: &str = "D";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthoritativeFenceProjection {
    pub namespace_key: String,
    pub issuer: String,
    pub d_fence_generation: u64,
    pub d_commit_cursor: u64,
    pub i_permission_epoch: u64,
    pub reason_digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorityRestoreGate {
    pub required_projections: Vec<AuthoritativeFenceProjection>,
    pub required_targets: Vec<AuthoritativeTargetFenceProjection>,
}

/// Canonical definition lives in `memory-domain`; this path is kept as a
/// re-export so existing callers keep the same type identity.
pub use memory_domain::CanonicalFenceTargetKind;

/// Canonical identity is (target_kind, target_id).
/// namespace_key is an associated scope, not target identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthoritativeTargetFenceProjection {
    pub target_kind: CanonicalFenceTargetKind,
    pub target_id: String,
    pub namespace_key: String,
    pub issuer: String,
    pub d_fence_generation: u64,
    pub d_commit_cursor: u64,
    pub i_permission_epoch: u64,
    pub reason_digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedFenceProjection {
    pub projection: AuthoritativeFenceProjection,
    pub signer_key_id: String,
    pub signature: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedTargetFenceProjection {
    pub projection: AuthoritativeTargetFenceProjection,
    pub signer_key_id: String,
    pub signature: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedAuthorityRestoreGate {
    pub required_projections: Vec<SignedFenceProjection>,
    pub required_targets: Vec<SignedTargetFenceProjection>,
}

/// RFC 2104 HMAC-SHA256 verifier for D-issued fence projections.
#[derive(Clone)]
pub struct HmacSha256FenceVerifier {
    key_id: String,
    secret: Vec<u8>,
}

impl fmt::Debug for HmacSha256FenceVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacSha256FenceVerifier")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl HmacSha256FenceVerifier {
    pub fn new(key_id: impl Into<String>, secret: impl AsRef<[u8]>) -> Self {
        Self {
            key_id: key_id.into(),
            secret: secret.as_ref().to_vec(),
        }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
        const BLOCK_SIZE: usize = 64;
        let mut key_block = [0u8; BLOCK_SIZE];
        if key.len() > BLOCK_SIZE {
            let hashed = Sha256::digest(key);
            key_block[..32].copy_from_slice(&hashed);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }

        let mut inner_pad = [0x36u8; BLOCK_SIZE];
        let mut outer_pad = [0x5cu8; BLOCK_SIZE];
        for i in 0..BLOCK_SIZE {
            inner_pad[i] ^= key_block[i];
            outer_pad[i] ^= key_block[i];
        }

        let mut inner = Sha256::new();
        inner.update(inner_pad);
        inner.update(message);
        let inner_hash = inner.finalize();

        let mut outer = Sha256::new();
        outer.update(outer_pad);
        outer.update(inner_hash);
        let out = outer.finalize();
        let mut result = [0u8; 32];
        result.copy_from_slice(&out);
        result
    }

    fn hex_encode(bytes: &[u8; 32]) -> String {
        let mut out = String::with_capacity(64);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    fn encode_namespace_message(
        namespace_key: &str,
        issuer: &str,
        d_fence_generation: u64,
        d_commit_cursor: u64,
        i_permission_epoch: u64,
        reason_digest: &str,
    ) -> Vec<u8> {
        fn push_str(buf: &mut Vec<u8>, s: &str) {
            buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
        let mut msg = Vec::new();
        msg.extend_from_slice(b"amb:fence:namespace:v1\x00");
        push_str(&mut msg, namespace_key);
        push_str(&mut msg, issuer);
        msg.extend_from_slice(&d_fence_generation.to_le_bytes());
        msg.extend_from_slice(&d_commit_cursor.to_le_bytes());
        msg.extend_from_slice(&i_permission_epoch.to_le_bytes());
        push_str(&mut msg, reason_digest);
        msg
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_target_message(
        target_kind: &str,
        target_id: &str,
        namespace_key: &str,
        issuer: &str,
        d_fence_generation: u64,
        d_commit_cursor: u64,
        i_permission_epoch: u64,
        reason_digest: &str,
    ) -> Vec<u8> {
        fn push_str(buf: &mut Vec<u8>, s: &str) {
            buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
        let mut msg = Vec::new();
        msg.extend_from_slice(b"amb:fence:target:v1\x00");
        push_str(&mut msg, target_kind);
        push_str(&mut msg, target_id);
        push_str(&mut msg, namespace_key);
        push_str(&mut msg, issuer);
        msg.extend_from_slice(&d_fence_generation.to_le_bytes());
        msg.extend_from_slice(&d_commit_cursor.to_le_bytes());
        msg.extend_from_slice(&i_permission_epoch.to_le_bytes());
        push_str(&mut msg, reason_digest);
        msg
    }

    pub fn sign_namespace_fence(&self, projection: &AuthoritativeFenceProjection) -> String {
        let msg = Self::encode_namespace_message(
            &projection.namespace_key,
            &projection.issuer,
            projection.d_fence_generation,
            projection.d_commit_cursor,
            projection.i_permission_epoch,
            &projection.reason_digest,
        );
        Self::hex_encode(&Self::hmac_sha256(&self.secret, &msg))
    }

    pub fn sign_target_fence(&self, projection: &AuthoritativeTargetFenceProjection) -> String {
        let msg = Self::encode_target_message(
            projection.target_kind.as_str(),
            &projection.target_id,
            &projection.namespace_key,
            &projection.issuer,
            projection.d_fence_generation,
            projection.d_commit_cursor,
            projection.i_permission_epoch,
            &projection.reason_digest,
        );
        Self::hex_encode(&Self::hmac_sha256(&self.secret, &msg))
    }
}

impl FenceSignatureVerifier for HmacSha256FenceVerifier {
    fn verify_namespace_fence(
        &self,
        key_id: &str,
        signature: &str,
        namespace_key: &str,
        issuer: &str,
        d_fence_generation: u64,
        d_commit_cursor: u64,
        i_permission_epoch: u64,
        reason_digest: &str,
    ) -> Result<(), FenceVerificationError> {
        if key_id.is_empty() || key_id == "LEGACY_UNVERIFIED" || signature.is_empty() {
            return Err(FenceVerificationError::MissingSignature);
        }
        if key_id != self.key_id {
            return Err(FenceVerificationError::UnknownKeyId);
        }
        let msg = Self::encode_namespace_message(
            namespace_key,
            issuer,
            d_fence_generation,
            d_commit_cursor,
            i_permission_epoch,
            reason_digest,
        );
        let expected = Self::hex_encode(&Self::hmac_sha256(&self.secret, &msg));
        if Self::constant_time_eq(expected.as_bytes(), signature.as_bytes()) {
            Ok(())
        } else {
            Err(FenceVerificationError::InvalidSignature)
        }
    }

    fn verify_target_fence(
        &self,
        key_id: &str,
        signature: &str,
        target_kind: &str,
        target_id: &str,
        namespace_key: &str,
        issuer: &str,
        d_fence_generation: u64,
        d_commit_cursor: u64,
        i_permission_epoch: u64,
        reason_digest: &str,
    ) -> Result<(), FenceVerificationError> {
        if key_id.is_empty() || key_id == "LEGACY_UNVERIFIED" || signature.is_empty() {
            return Err(FenceVerificationError::MissingSignature);
        }
        if key_id != self.key_id {
            return Err(FenceVerificationError::UnknownKeyId);
        }
        let msg = Self::encode_target_message(
            target_kind,
            target_id,
            namespace_key,
            issuer,
            d_fence_generation,
            d_commit_cursor,
            i_permission_epoch,
            reason_digest,
        );
        let expected = Self::hex_encode(&Self::hmac_sha256(&self.secret, &msg));
        if Self::constant_time_eq(expected.as_bytes(), signature.as_bytes()) {
            Ok(())
        } else {
            Err(FenceVerificationError::InvalidSignature)
        }
    }
}

fn ensure_no_symlink(path: &Path) -> Result<(), AuthoritativeFenceError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AuthoritativeFenceError::Integrity(format!(
                "refusing symlink path: {}",
                path.display()
            )));
        }
    }
    let mut current = path.parent();
    while let Some(dir) = current {
        if dir.as_os_str().is_empty() {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(dir) {
            if meta.file_type().is_symlink() {
                return Err(AuthoritativeFenceError::Integrity(format!(
                    "refusing symlink ancestor directory: {}",
                    dir.display()
                )));
            }
        }
        current = dir.parent();
    }
    Ok(())
}

#[derive(Clone)]
pub struct AuthoritativeForgetFence {
    path: PathBuf,
    verifier: Option<Arc<dyn FenceSignatureVerifier + Send + Sync>>,
}

impl fmt::Debug for AuthoritativeForgetFence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthoritativeForgetFence")
            .field("path", &self.path)
            .field("has_verifier", &self.verifier.is_some())
            .finish()
    }
}

impl AuthoritativeForgetFence {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuthoritativeFenceError> {
        let path = path.as_ref().to_path_buf();
        ensure_no_symlink(&path)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut conn = Connection::open(&path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;",
        )?;
        crate::migrations::migrate_authoritative_fence(&mut conn)?;
        Ok(Self {
            path,
            verifier: None,
        })
    }

    pub fn open_with_verifier(
        path: impl AsRef<Path>,
        verifier: Arc<dyn FenceSignatureVerifier + Send + Sync>,
    ) -> Result<Self, AuthoritativeFenceError> {
        Ok(Self::open(path)?.with_verifier(verifier))
    }

    pub fn with_verifier(
        mut self,
        verifier: Arc<dyn FenceSignatureVerifier + Send + Sync>,
    ) -> Self {
        self.verifier = Some(verifier);
        self
    }

    fn connect(&self) -> Result<Connection, AuthoritativeFenceError> {
        ensure_no_symlink(&self.path)?;
        let conn = Connection::open(&self.path)?;
        conn.execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")?;
        Ok(conn)
    }

    fn validate_projection_fields(
        projection: &AuthoritativeFenceProjection,
    ) -> Result<(), AuthoritativeFenceError> {
        validate_identifier_str(&projection.namespace_key)
            .map_err(|_| AuthoritativeFenceError::InvalidProjection("invalid namespace_key"))?;

        if projection.issuer != D_AUTHORITY_ISSUER {
            return Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                "projection was not issued by D",
            ));
        }

        validate_identifier_str(&projection.reason_digest)
            .map_err(|_| AuthoritativeFenceError::InvalidProjection("invalid reason_digest"))?;

        for value in [
            projection.d_fence_generation,
            projection.d_commit_cursor,
            projection.i_permission_epoch,
        ] {
            if value == 0 || value > i64::MAX as u64 {
                return Err(AuthoritativeFenceError::InvalidProjection(
                    "authority values must be positive SQLite integers",
                ));
            }
        }
        Ok(())
    }

    fn validate_target_projection_fields(
        projection: &AuthoritativeTargetFenceProjection,
    ) -> Result<(), AuthoritativeFenceError> {
        validate_identifier_str(&projection.target_id)
            .map_err(|_| AuthoritativeFenceError::InvalidProjection("invalid target_id"))?;

        validate_identifier_str(&projection.namespace_key)
            .map_err(|_| AuthoritativeFenceError::InvalidProjection("invalid namespace_key"))?;

        if projection.issuer != D_AUTHORITY_ISSUER {
            return Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                "target projection was not issued by D",
            ));
        }

        validate_identifier_str(&projection.reason_digest)
            .map_err(|_| AuthoritativeFenceError::InvalidProjection("invalid reason_digest"))?;

        for value in [
            projection.d_fence_generation,
            projection.d_commit_cursor,
            projection.i_permission_epoch,
        ] {
            if value == 0 || value > i64::MAX as u64 {
                return Err(AuthoritativeFenceError::InvalidProjection(
                    "authority values must be positive SQLite integers",
                ));
            }
        }
        Ok(())
    }

    /// Read the D-issued projection recorded for one namespace, if any.
    pub fn projection_for(
        &self,
        namespace_key: &str,
    ) -> Result<Option<AuthoritativeFenceProjection>, AuthoritativeFenceError> {
        validate_identifier_str(namespace_key)
            .map_err(|_| AuthoritativeFenceError::InvalidProjection("invalid namespace_key"))?;
        let conn = self.connect()?;
        let row = conn
            .query_row(
                "SELECT issuer, d_fence_generation, d_commit_cursor,
                        i_permission_epoch, reason_digest, signer_key_id, signature
                 FROM authoritative_forget_projections
                 WHERE namespace_key=?1",
                [namespace_key],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)? as u64,
                        row.get::<_, i64>(2)? as u64,
                        row.get::<_, i64>(3)? as u64,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            issuer,
            d_fence_generation,
            d_commit_cursor,
            i_permission_epoch,
            reason_digest,
            signer_key_id,
            signature,
        )) = row
        else {
            return Ok(None);
        };

        if let Some(verifier) = &self.verifier {
            verifier
                .verify_namespace_fence(
                    &signer_key_id,
                    &signature,
                    namespace_key,
                    &issuer,
                    d_fence_generation,
                    d_commit_cursor,
                    i_permission_epoch,
                    &reason_digest,
                )
                .map_err(|_| {
                    AuthoritativeFenceError::InvalidProjection(
                        "namespace projection failed cryptographic verification",
                    )
                })?;
        }

        Ok(Some(AuthoritativeFenceProjection {
            namespace_key: namespace_key.to_owned(),
            issuer,
            d_fence_generation,
            d_commit_cursor,
            i_permission_epoch,
            reason_digest,
        }))
    }

    /// Verifies every persisted namespace and target fence signature using the configured verifier.
    pub fn verify_stored_projections(&self) -> Result<(), AuthoritativeFenceError> {
        let Some(verifier) = &self.verifier else {
            return Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                "no fence signature verifier configured",
            ));
        };
        let conn = self.connect()?;

        let mut ns_stmt = conn.prepare(
            "SELECT namespace_key, issuer, d_fence_generation, d_commit_cursor,
                    i_permission_epoch, reason_digest, signer_key_id, signature
             FROM authoritative_forget_projections",
        )?;
        let ns_rows = ns_stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)? as u64,
                row.get::<_, i64>(3)? as u64,
                row.get::<_, i64>(4)? as u64,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?;
        for row in ns_rows {
            let (ns, issuer, gen, cursor, epoch, digest, key_id, sig) = row?;
            verifier
                .verify_namespace_fence(&key_id, &sig, &ns, &issuer, gen, cursor, epoch, &digest)
                .map_err(|_| {
                    AuthoritativeFenceError::NonAuthoritativeIssuer(
                        "stored namespace projection signature invalid",
                    )
                })?;
        }

        let mut target_stmt = conn.prepare(
            "SELECT target_kind, target_id, namespace_key, issuer, d_fence_generation,
                    d_commit_cursor, i_permission_epoch, reason_digest, signer_key_id, signature
             FROM authoritative_target_fences",
        )?;
        let target_rows = target_stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)? as u64,
                row.get::<_, i64>(5)? as u64,
                row.get::<_, i64>(6)? as u64,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
            ))
        })?;
        for row in target_rows {
            let (kind, tid, ns, issuer, gen, cursor, epoch, digest, key_id, sig) = row?;
            verifier
                .verify_target_fence(
                    &key_id, &sig, &kind, &tid, &ns, &issuer, gen, cursor, epoch, &digest,
                )
                .map_err(|_| {
                    AuthoritativeFenceError::NonAuthoritativeIssuer(
                        "stored target projection signature invalid",
                    )
                })?;
        }

        Ok(())
    }

    /// Every D-issued projection currently recorded, one row per namespace.
    pub fn projections(
        &self,
    ) -> Result<Vec<AuthoritativeFenceProjection>, AuthoritativeFenceError> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT namespace_key, issuer, d_fence_generation, d_commit_cursor,
                    i_permission_epoch, reason_digest
             FROM authoritative_forget_projections
             ORDER BY namespace_key",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AuthoritativeFenceProjection {
                namespace_key: row.get(0)?,
                issuer: row.get(1)?,
                d_fence_generation: row.get::<_, i64>(2)? as u64,
                d_commit_cursor: row.get::<_, i64>(3)? as u64,
                i_permission_epoch: row.get::<_, i64>(4)? as u64,
                reason_digest: row.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn target_projections(
        &self,
    ) -> Result<Vec<AuthoritativeTargetFenceProjection>, AuthoritativeFenceError> {
        let conn = self.connect()?;

        let mut stmt = conn.prepare(
            "SELECT target_kind, target_id, namespace_key, issuer,
                    d_fence_generation, d_commit_cursor,
                    i_permission_epoch, reason_digest
             FROM authoritative_target_fences
             ORDER BY target_kind, target_id",
        )?;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        rows.into_iter()
            .map(
                |(
                    kind,
                    target_id,
                    namespace_key,
                    issuer,
                    generation,
                    cursor,
                    epoch,
                    reason_digest,
                )| {
                    let target_kind = match kind.as_str() {
                        "Memory" => CanonicalFenceTargetKind::Memory,
                        "Version" => CanonicalFenceTargetKind::Version,
                        _ => {
                            return Err(AuthoritativeFenceError::InvalidProjection(
                                "unknown canonical target kind",
                            ));
                        }
                    };

                    let generation = u64::try_from(generation).map_err(|_| {
                        AuthoritativeFenceError::InvalidProjection(
                            "negative target D fence generation",
                        )
                    })?;
                    let cursor = u64::try_from(cursor).map_err(|_| {
                        AuthoritativeFenceError::InvalidProjection(
                            "negative target D commit cursor",
                        )
                    })?;
                    let epoch = u64::try_from(epoch).map_err(|_| {
                        AuthoritativeFenceError::InvalidProjection(
                            "negative target I permission epoch",
                        )
                    })?;

                    Ok(AuthoritativeTargetFenceProjection {
                        target_kind,
                        target_id,
                        namespace_key,
                        issuer,
                        d_fence_generation: generation,
                        d_commit_cursor: cursor,
                        i_permission_epoch: epoch,
                        reason_digest,
                    })
                },
            )
            .collect()
    }

    pub fn restore_gate_from_persisted_state(
        &self,
    ) -> Result<AuthorityRestoreGate, AuthoritativeFenceError> {
        let required_projections = self.projections()?;
        let required_targets = self.target_projections()?;

        if required_projections.is_empty() && required_targets.is_empty() {
            return Err(AuthoritativeFenceError::StaleProjection(
                "persisted authority state has no restore requirements",
            ));
        }

        Ok(AuthorityRestoreGate {
            required_projections,
            required_targets,
        })
    }

    pub fn is_namespace_fenced(
        &self,
        namespace_key: &str,
    ) -> Result<bool, AuthoritativeFenceError> {
        let conn = self.connect()?;
        Ok(conn.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM authoritative_forget_projections
                 WHERE namespace_key=?1
             )",
            [namespace_key],
            |row| row.get(0),
        )?)
    }

    pub fn apply_signed_projection(
        &self,
        signed: &SignedFenceProjection,
    ) -> Result<(), AuthoritativeFenceError> {
        Self::validate_projection_fields(&signed.projection)?;
        let Some(verifier) = &self.verifier else {
            return Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                "no fence signature verifier configured",
            ));
        };
        verifier
            .verify_namespace_fence(
                &signed.signer_key_id,
                &signed.signature,
                &signed.projection.namespace_key,
                &signed.projection.issuer,
                signed.projection.d_fence_generation,
                signed.projection.d_commit_cursor,
                signed.projection.i_permission_epoch,
                &signed.projection.reason_digest,
            )
            .map_err(|_| {
                AuthoritativeFenceError::NonAuthoritativeIssuer(
                    "namespace projection signature verification failed",
                )
            })?;

        self.apply_projection_inner(&signed.projection, &signed.signer_key_id, &signed.signature)
    }

    pub fn apply_projection(
        &self,
        projection: &AuthoritativeFenceProjection,
    ) -> Result<(), AuthoritativeFenceError> {
        if self.verifier.is_some() {
            return Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                "verifier configured: unsigned apply_projection is rejected",
            ));
        }
        Self::validate_projection_fields(projection)?;
        self.apply_projection_inner(projection, "LEGACY_UNVERIFIED", "")
    }

    fn apply_projection_inner(
        &self,
        projection: &AuthoritativeFenceProjection,
        signer_key_id: &str,
        signature: &str,
    ) -> Result<(), AuthoritativeFenceError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let existing = tx
            .query_row(
                "SELECT issuer, d_fence_generation, d_commit_cursor,
                        i_permission_epoch, reason_digest
                 FROM authoritative_forget_projections
                 WHERE namespace_key=?1",
                [&projection.namespace_key],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?;

        if let Some((issuer, old_gen, old_cursor, old_epoch, old_digest)) = existing {
            if issuer != D_AUTHORITY_ISSUER {
                return Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                    "stored projection has no verified D issuer",
                ));
            }

            let old_gen = old_gen as u64;
            let old_cursor = old_cursor as u64;
            let old_epoch = old_epoch as u64;

            if old_gen == projection.d_fence_generation
                && old_cursor == projection.d_commit_cursor
                && old_epoch == projection.i_permission_epoch
                && old_digest == projection.reason_digest
            {
                tx.commit()?;
                return Ok(());
            }

            if projection.d_fence_generation < old_gen {
                return Err(AuthoritativeFenceError::AuthorityRegression(
                    "D fence generation moved backwards",
                ));
            }

            if projection.d_commit_cursor < old_cursor {
                return Err(AuthoritativeFenceError::AuthorityRegression(
                    "D commit cursor moved backwards",
                ));
            }

            if projection.i_permission_epoch < old_epoch {
                return Err(AuthoritativeFenceError::AuthorityRegression(
                    "I permission epoch moved backwards",
                ));
            }

            if projection.d_fence_generation == old_gen {
                return Err(AuthoritativeFenceError::AuthorityConflict(
                    "same D generation has different projection contents",
                ));
            }

            tx.execute(
                "UPDATE authoritative_forget_projections
                 SET issuer=?1,
                     d_fence_generation=?2,
                     d_commit_cursor=?3,
                     i_permission_epoch=?4,
                     reason_digest=?5,
                     signer_key_id=?6,
                     signature=?7,
                     recorded_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 WHERE namespace_key=?8",
                params![
                    projection.issuer,
                    projection.d_fence_generation as i64,
                    projection.d_commit_cursor as i64,
                    projection.i_permission_epoch as i64,
                    projection.reason_digest,
                    signer_key_id,
                    signature,
                    projection.namespace_key
                ],
            )?;

            tx.commit()?;
            return Ok(());
        }

        tx.execute(
            "INSERT INTO authoritative_forget_projections
             (namespace_key, issuer, d_fence_generation, d_commit_cursor,
              i_permission_epoch, reason_digest, signer_key_id, signature, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                     strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
            params![
                projection.namespace_key,
                projection.issuer,
                projection.d_fence_generation as i64,
                projection.d_commit_cursor as i64,
                projection.i_permission_epoch as i64,
                projection.reason_digest,
                signer_key_id,
                signature
            ],
        )?;

        tx.commit()?;
        Ok(())
    }

    pub fn is_target_fenced(
        &self,
        target_kind: CanonicalFenceTargetKind,
        target_id: &str,
    ) -> Result<bool, AuthoritativeFenceError> {
        if target_id.trim().is_empty() {
            return Err(AuthoritativeFenceError::InvalidProjection(
                "empty target_id",
            ));
        }

        let conn = self.connect()?;
        Ok(conn.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM authoritative_target_fences
                 WHERE target_kind=?1 AND target_id=?2
             )",
            params![target_kind.as_str(), target_id],
            |row| row.get(0),
        )?)
    }

    pub fn target_projection_for(
        &self,
        target_kind: CanonicalFenceTargetKind,
        target_id: &str,
    ) -> Result<Option<AuthoritativeTargetFenceProjection>, AuthoritativeFenceError> {
        validate_identifier_str(target_id)
            .map_err(|_| AuthoritativeFenceError::InvalidProjection("invalid target_id"))?;
        let conn = self.connect()?;
        let row = conn
            .query_row(
                "SELECT namespace_key, issuer, d_fence_generation, d_commit_cursor,
                        i_permission_epoch, reason_digest, signer_key_id, signature
                 FROM authoritative_target_fences
                 WHERE target_kind=?1 AND target_id=?2",
                params![target_kind.as_str(), target_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)? as u64,
                        row.get::<_, i64>(3)? as u64,
                        row.get::<_, i64>(4)? as u64,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            namespace_key,
            issuer,
            d_fence_generation,
            d_commit_cursor,
            i_permission_epoch,
            reason_digest,
            signer_key_id,
            signature,
        )) = row
        else {
            return Ok(None);
        };

        if let Some(verifier) = &self.verifier {
            verifier
                .verify_target_fence(
                    &signer_key_id,
                    &signature,
                    target_kind.as_str(),
                    target_id,
                    &namespace_key,
                    &issuer,
                    d_fence_generation,
                    d_commit_cursor,
                    i_permission_epoch,
                    &reason_digest,
                )
                .map_err(|_| {
                    AuthoritativeFenceError::InvalidProjection(
                        "target projection failed cryptographic verification",
                    )
                })?;
        }

        Ok(Some(AuthoritativeTargetFenceProjection {
            target_kind,
            target_id: target_id.to_owned(),
            namespace_key,
            issuer,
            d_fence_generation,
            d_commit_cursor,
            i_permission_epoch,
            reason_digest,
        }))
    }

    pub fn apply_signed_target_projection(
        &self,
        signed: &SignedTargetFenceProjection,
    ) -> Result<(), AuthoritativeFenceError> {
        Self::validate_target_projection_fields(&signed.projection)?;
        let Some(verifier) = &self.verifier else {
            return Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                "no fence signature verifier configured",
            ));
        };
        verifier
            .verify_target_fence(
                &signed.signer_key_id,
                &signed.signature,
                signed.projection.target_kind.as_str(),
                &signed.projection.target_id,
                &signed.projection.namespace_key,
                &signed.projection.issuer,
                signed.projection.d_fence_generation,
                signed.projection.d_commit_cursor,
                signed.projection.i_permission_epoch,
                &signed.projection.reason_digest,
            )
            .map_err(|_| {
                AuthoritativeFenceError::NonAuthoritativeIssuer(
                    "target projection signature verification failed",
                )
            })?;

        self.apply_target_projection_inner(
            &signed.projection,
            &signed.signer_key_id,
            &signed.signature,
        )
    }

    pub fn apply_target_projection(
        &self,
        projection: &AuthoritativeTargetFenceProjection,
    ) -> Result<(), AuthoritativeFenceError> {
        if self.verifier.is_some() {
            return Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                "verifier configured: unsigned apply_target_projection is rejected",
            ));
        }
        Self::validate_target_projection_fields(projection)?;
        self.apply_target_projection_inner(projection, "LEGACY_UNVERIFIED", "")
    }

    fn apply_target_projection_inner(
        &self,
        projection: &AuthoritativeTargetFenceProjection,
        signer_key_id: &str,
        signature: &str,
    ) -> Result<(), AuthoritativeFenceError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let existing = tx
            .query_row(
                "SELECT namespace_key, issuer, d_fence_generation, d_commit_cursor,
                        i_permission_epoch, reason_digest
                 FROM authoritative_target_fences
                 WHERE target_kind=?1 AND target_id=?2",
                params![projection.target_kind.as_str(), projection.target_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()?;

        if let Some((namespace, issuer, generation, cursor, epoch, digest)) = existing {
            if issuer != D_AUTHORITY_ISSUER {
                return Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                    "stored target projection has no verified D issuer",
                ));
            }

            if namespace == projection.namespace_key
                && generation as u64 == projection.d_fence_generation
                && cursor as u64 == projection.d_commit_cursor
                && epoch as u64 == projection.i_permission_epoch
                && digest == projection.reason_digest
            {
                tx.commit()?;
                return Ok(());
            }

            let (generation, cursor, epoch) = (generation as u64, cursor as u64, epoch as u64);
            if projection.d_fence_generation < generation
                || projection.d_commit_cursor < cursor
                || projection.i_permission_epoch < epoch
            {
                return Err(AuthoritativeFenceError::AuthorityRegression(
                    "target projection moved backwards",
                ));
            }

            if projection.d_fence_generation == generation {
                return Err(AuthoritativeFenceError::AuthorityConflict(
                    "same target generation has different projection contents",
                ));
            }

            tx.execute(
                "UPDATE authoritative_target_fences
                 SET namespace_key=?1,
                     issuer=?2,
                     d_fence_generation=?3,
                     d_commit_cursor=?4,
                     i_permission_epoch=?5,
                     reason_digest=?6,
                     signer_key_id=?7,
                     signature=?8,
                     recorded_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 WHERE target_kind=?9 AND target_id=?10",
                params![
                    projection.namespace_key,
                    projection.issuer,
                    projection.d_fence_generation as i64,
                    projection.d_commit_cursor as i64,
                    projection.i_permission_epoch as i64,
                    projection.reason_digest,
                    signer_key_id,
                    signature,
                    projection.target_kind.as_str(),
                    projection.target_id
                ],
            )?;

            tx.commit()?;
            return Ok(());
        }

        tx.execute(
            "INSERT INTO authoritative_target_fences
             (target_kind, target_id, namespace_key, issuer,
              d_fence_generation, d_commit_cursor,
              i_permission_epoch, reason_digest, signer_key_id, signature, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                     strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
            params![
                projection.target_kind.as_str(),
                projection.target_id,
                projection.namespace_key,
                projection.issuer,
                projection.d_fence_generation as i64,
                projection.d_commit_cursor as i64,
                projection.i_permission_epoch as i64,
                projection.reason_digest,
                signer_key_id,
                signature
            ],
        )?;

        tx.commit()?;
        Ok(())
    }

    pub fn restore_backup_with_signed_gate(
        &self,
        backup: impl AsRef<Path>,
        live: impl AsRef<Path>,
        gate: &SignedAuthorityRestoreGate,
    ) -> Result<usize, AuthoritativeFenceError> {
        self.restore_backup_with_signed_gate_inner(backup, live, gate, None)
    }

    /// Restores a backup atomically after verifying all signed restore gate
    /// projections and stored signatures, while persisting the monotonic
    /// `restore_anchor_binding` inside the staging transaction prior to live
    /// file activation.
    pub fn restore_backup_with_signed_gate_and_anchor(
        &self,
        backup: impl AsRef<Path>,
        live: impl AsRef<Path>,
        gate: &SignedAuthorityRestoreGate,
        anchor: &AntiRollbackAnchor,
    ) -> Result<usize, AuthoritativeFenceError> {
        self.restore_backup_with_signed_gate_inner(backup, live, gate, Some(anchor))
    }

    fn restore_backup_with_signed_gate_inner(
        &self,
        backup: impl AsRef<Path>,
        live: impl AsRef<Path>,
        gate: &SignedAuthorityRestoreGate,
        anchor: Option<&AntiRollbackAnchor>,
    ) -> Result<usize, AuthoritativeFenceError> {
        let Some(verifier) = &self.verifier else {
            return Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                "no fence signature verifier configured",
            ));
        };

        for item in &gate.required_projections {
            verifier
                .verify_namespace_fence(
                    &item.signer_key_id,
                    &item.signature,
                    &item.projection.namespace_key,
                    &item.projection.issuer,
                    item.projection.d_fence_generation,
                    item.projection.d_commit_cursor,
                    item.projection.i_permission_epoch,
                    &item.projection.reason_digest,
                )
                .map_err(|_| {
                    AuthoritativeFenceError::NonAuthoritativeIssuer(
                        "signed restore gate namespace projection invalid",
                    )
                })?;
        }
        for item in &gate.required_targets {
            verifier
                .verify_target_fence(
                    &item.signer_key_id,
                    &item.signature,
                    item.projection.target_kind.as_str(),
                    &item.projection.target_id,
                    &item.projection.namespace_key,
                    &item.projection.issuer,
                    item.projection.d_fence_generation,
                    item.projection.d_commit_cursor,
                    item.projection.i_permission_epoch,
                    &item.projection.reason_digest,
                )
                .map_err(|_| {
                    AuthoritativeFenceError::NonAuthoritativeIssuer(
                        "signed restore gate target projection invalid",
                    )
                })?;
        }
        self.verify_stored_projections()?;

        let unsigned_gate = AuthorityRestoreGate {
            required_projections: gate
                .required_projections
                .iter()
                .map(|item| item.projection.clone())
                .collect(),
            required_targets: gate
                .required_targets
                .iter()
                .map(|item| item.projection.clone())
                .collect(),
        };
        self.restore_backup_with_gate_inner(backup, live, &unsigned_gate, anchor)
    }

    pub fn restore_backup_with_gate(
        &self,
        backup: impl AsRef<Path>,
        live: impl AsRef<Path>,
        gate: &AuthorityRestoreGate,
    ) -> Result<usize, AuthoritativeFenceError> {
        if self.verifier.is_some() {
            return Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                "verifier configured: unsigned restore_backup_with_gate is rejected",
            ));
        }
        self.restore_backup_with_gate_inner(backup, live, gate, None)
    }

    /// Restores a backup atomically while persisting the monotonic
    /// `restore_anchor_binding` inside the staging transaction prior to
    /// live file activation.
    pub fn restore_backup_with_gate_and_anchor(
        &self,
        backup: impl AsRef<Path>,
        live: impl AsRef<Path>,
        gate: &AuthorityRestoreGate,
        anchor: &AntiRollbackAnchor,
    ) -> Result<usize, AuthoritativeFenceError> {
        if self.verifier.is_some() {
            return Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                "verifier configured: unsigned restore_backup_with_gate_and_anchor is rejected",
            ));
        }
        self.restore_backup_with_gate_inner(backup, live, gate, Some(anchor))
    }

    fn restore_backup_with_gate_inner(
        &self,
        backup: impl AsRef<Path>,
        live: impl AsRef<Path>,
        gate: &AuthorityRestoreGate,
        anchor: Option<&AntiRollbackAnchor>,
    ) -> Result<usize, AuthoritativeFenceError> {
        let backup = backup.as_ref();
        let live = live.as_ref();
        ensure_no_symlink(backup)?;
        ensure_no_symlink(live)?;

        let mut fence_conn = self.connect()?;
        let tx = fence_conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        if gate.required_projections.is_empty() && gate.required_targets.is_empty() {
            return Err(AuthoritativeFenceError::StaleProjection(
                "restore gate has no requirements",
            ));
        }

        for required in &gate.required_projections {
            if required.namespace_key.trim().is_empty()
                || required.reason_digest.trim().is_empty()
                || required.issuer != D_AUTHORITY_ISSUER
                || required.d_fence_generation == 0
                || required.d_commit_cursor == 0
                || required.i_permission_epoch == 0
                || required.d_fence_generation > i64::MAX as u64
                || required.d_commit_cursor > i64::MAX as u64
                || required.i_permission_epoch > i64::MAX as u64
            {
                return Err(AuthoritativeFenceError::InvalidProjection(
                    "invalid D restore requirement",
                ));
            }

            let actual = tx
                .query_row(
                    "SELECT issuer, d_fence_generation, d_commit_cursor,
                            i_permission_epoch, reason_digest
                     FROM authoritative_forget_projections
                     WHERE namespace_key=?1",
                    [&required.namespace_key],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)? as u64,
                            row.get::<_, i64>(2)? as u64,
                            row.get::<_, i64>(3)? as u64,
                            row.get::<_, String>(4)?,
                        ))
                    },
                )
                .optional()?;

            let Some((issuer, generation, cursor, epoch, digest)) = actual else {
                return Err(AuthoritativeFenceError::StaleProjection(
                    "required namespace projection is missing",
                ));
            };

            if issuer != D_AUTHORITY_ISSUER {
                return Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                    "restore projection is not D-issued",
                ));
            }

            if generation < required.d_fence_generation
                || cursor < required.d_commit_cursor
                || epoch < required.i_permission_epoch
            {
                return Err(AuthoritativeFenceError::StaleProjection(
                    "namespace projection does not cover required D snapshot",
                ));
            }

            if generation == required.d_fence_generation
                && (cursor != required.d_commit_cursor || digest != required.reason_digest)
            {
                return Err(AuthoritativeFenceError::StaleProjection(
                    "same-generation projection differs from required D snapshot",
                ));
            }
        }

        for required in &gate.required_targets {
            if required.target_id.trim().is_empty()
                || required.namespace_key.trim().is_empty()
                || required.reason_digest.trim().is_empty()
                || required.issuer != D_AUTHORITY_ISSUER
                || required.d_fence_generation == 0
                || required.d_commit_cursor == 0
                || required.i_permission_epoch == 0
                || required.d_fence_generation > i64::MAX as u64
                || required.d_commit_cursor > i64::MAX as u64
                || required.i_permission_epoch > i64::MAX as u64
            {
                return Err(AuthoritativeFenceError::InvalidProjection(
                    "invalid D restore requirement for a canonical target",
                ));
            }

            let actual = tx
                .query_row(
                    "SELECT issuer, d_fence_generation, d_commit_cursor,
                            i_permission_epoch, reason_digest
                     FROM authoritative_target_fences
                     WHERE target_kind=?1 AND target_id=?2",
                    params![required.target_kind.as_str(), required.target_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)? as u64,
                            row.get::<_, i64>(2)? as u64,
                            row.get::<_, i64>(3)? as u64,
                            row.get::<_, String>(4)?,
                        ))
                    },
                )
                .optional()?;

            let Some((issuer, generation, cursor, epoch, digest)) = actual else {
                return Err(AuthoritativeFenceError::StaleProjection(
                    "required canonical target projection is missing",
                ));
            };

            if issuer != D_AUTHORITY_ISSUER {
                return Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                    "restore target projection is not D-issued",
                ));
            }

            if generation < required.d_fence_generation
                || cursor < required.d_commit_cursor
                || epoch < required.i_permission_epoch
            {
                return Err(AuthoritativeFenceError::StaleProjection(
                    "canonical target projection does not cover required D snapshot",
                ));
            }

            if generation == required.d_fence_generation
                && (cursor != required.d_commit_cursor || digest != required.reason_digest)
            {
                return Err(AuthoritativeFenceError::StaleProjection(
                    "same-generation target projection differs from required D snapshot",
                ));
            }
        }

        let mut proj_stmt =
            tx.prepare("SELECT namespace_key FROM authoritative_forget_projections")?;
        let live_namespaces: Vec<String> = proj_stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<_, _>>()?;
        drop(proj_stmt);
        for live_ns in &live_namespaces {
            if !gate
                .required_projections
                .iter()
                .any(|req| &req.namespace_key == live_ns)
            {
                return Err(AuthoritativeFenceError::StaleProjection(
                    "restore gate does not cover every live D-fenced namespace",
                ));
            }
        }

        let namespaces: Vec<String> = gate
            .required_projections
            .iter()
            .map(|required| required.namespace_key.clone())
            .collect();

        let mut stmt = tx.prepare(
            "SELECT target_kind, target_id, namespace_key
             FROM authoritative_target_fences",
        )?;
        let target_fences: Vec<(String, String, String)> = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<Result<_, _>>()?;
        drop(stmt);

        for (target_kind, target_id, namespace_key) in &target_fences {
            if !gate.required_targets.iter().any(|req| {
                req.target_kind.as_str() == target_kind
                    && &req.target_id == target_id
                    && &req.namespace_key == namespace_key
            }) {
                return Err(AuthoritativeFenceError::StaleProjection(
                    "restore gate does not cover every live D-fenced target",
                ));
            }
        }

        let memory_target_fences: Vec<(String, String)> = target_fences
            .into_iter()
            .filter_map(|(target_kind, target_id, namespace_key)| {
                if target_kind == "Memory" || target_kind == "Version" {
                    Some((target_id, namespace_key))
                } else {
                    None
                }
            })
            .collect();

        let parent = live.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        ensure_no_symlink(parent)?;

        if live.is_dir() {
            return Err(AuthoritativeFenceError::Io(std::io::Error::new(
                std::io::ErrorKind::IsADirectory,
                "live restore path is a directory",
            )));
        }

        let file_name = live
            .file_name()
            .ok_or(AuthoritativeFenceError::InvalidProjection(
                "live path has no filename",
            ))?;
        let stage_seq = RESTORE_STAGE_COUNTER.fetch_add(1, Ordering::SeqCst);
        let stage = parent.join(format!(
            ".{}.restore-{}-{stage_seq}.tmp",
            file_name.to_string_lossy(),
            std::process::id()
        ));
        ensure_no_symlink(&stage)?;

        let result = (|| {
            fs::copy(backup, &stage)?;
            let mut staged = Connection::open(&stage)?;
            staged.execute_batch("PRAGMA secure_delete = ON; PRAGMA foreign_keys = ON;")?;

            let mut staged_tx = SqliteUnitOfWork::begin(&mut staged).map_err(|error| {
                AuthoritativeFenceError::Integrity(format!(
                    "failed to begin staging UoW transaction: {error:?}"
                ))
            })?;

            for table in ["accepted_events", "event_payloads", "compile_outbox"] {
                let exists: bool = staged_tx.query_row(
                    "SELECT EXISTS(
                         SELECT 1 FROM sqlite_master
                         WHERE type='table' AND name=?1
                     )",
                    [table],
                    |row| row.get(0),
                )?;
                if !exists {
                    return Err(AuthoritativeFenceError::MissingSchema(table));
                }
            }

            let mut purged = 0usize;
            let select_sql = if memory_target_fences.is_empty() {
                "SELECT event_row, scope_json, '' FROM accepted_events"
            } else {
                "SELECT event_row, scope_json, envelope_json FROM accepted_events"
            };
            let rows = staged_tx.query_collect(select_sql, [], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;

            let mut event_rows = Vec::new();

            for (event_row, scope_json, envelope_json) in rows {
                let value: serde_json::Value = serde_json::from_str(&scope_json)
                    .map_err(|e| AuthoritativeFenceError::Integrity(e.to_string()))?;
                let scopes = value
                    .as_array()
                    .ok_or(AuthoritativeFenceError::InvalidScope(event_row))?;

                let mut scope_namespaces = Vec::new();

                for scope in scopes {
                    let object = scope
                        .as_object()
                        .ok_or(AuthoritativeFenceError::InvalidScope(event_row))?;
                    let scope_id = object
                        .get("scope_id")
                        .ok_or(AuthoritativeFenceError::InvalidScope(event_row))?;
                    let valid_id = match scope_id {
                        serde_json::Value::String(value) => !value.trim().is_empty(),
                        serde_json::Value::Number(value) => value.as_i64().is_some_and(|id| id > 0),
                        _ => false,
                    };
                    if !valid_id {
                        return Err(AuthoritativeFenceError::InvalidScope(event_row));
                    }

                    let _ = object
                        .get("scope_kind")
                        .and_then(serde_json::Value::as_str)
                        .filter(|value| !value.trim().is_empty())
                        .ok_or(AuthoritativeFenceError::InvalidScope(event_row))?;

                    let scope_namespace = object
                        .get("namespace_key")
                        .and_then(serde_json::Value::as_str)
                        .ok_or(AuthoritativeFenceError::InvalidScope(event_row))?;

                    scope_namespaces.push(scope_namespace);
                }

                let namespace_match = scope_namespaces.iter().any(|scope_namespace| {
                    namespaces
                        .iter()
                        .any(|namespace| *scope_namespace == namespace.as_str())
                });

                let target_match = if memory_target_fences.is_empty() {
                    false
                } else {
                    let envelope: serde_json::Value = serde_json::from_str(&envelope_json)
                        .map_err(|e| AuthoritativeFenceError::Integrity(e.to_string()))?;

                    memory_target_fences
                        .iter()
                        .any(|(target_id, target_namespace)| {
                            let in_namespace = scope_namespaces.iter().any(|scope_namespace| {
                                *scope_namespace == target_namespace.as_str()
                            });

                            if !in_namespace {
                                return false;
                            }

                            let source_id_matches = envelope
                                .get("source_id")
                                .and_then(serde_json::Value::as_str)
                                == Some(target_id.as_str());

                            let payload_ref_matches = envelope
                                .get("payload_ref")
                                .and_then(serde_json::Value::as_str)
                                == Some(format!("payload-{target_id}").as_str());

                            source_id_matches || payload_ref_matches
                        })
                };

                if namespace_match || target_match {
                    event_rows.push(event_row);
                }
            }

            for event_row in event_rows {
                for table in ["compile_outbox", "event_payloads", "accepted_events"] {
                    let changed = staged_tx.execute(
                        &format!("DELETE FROM {table} WHERE event_row=?1"),
                        [event_row],
                    )?;
                    if table == "accepted_events" {
                        purged += changed;
                    }
                }
            }

            // Enforce and persist Forget fences into restored Storage tables
            // inside the same atomic staging transaction whenever this backup
            // carries canonical Storage schema (`memories`), so the very first
            // post-restore read/search/compile/T2 sees the fence without any
            // manual post-restore re-projection.
            let has_storage_memories: bool = staged_tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='memories')",
                [],
                |row| row.get(0),
            )?;
            if has_storage_memories {
                for required_target in &gate.required_targets {
                    let target_oid =
                        OpaqueId::new(required_target.target_id.clone()).map_err(|_| {
                            AuthoritativeFenceError::InvalidProjection(
                                "invalid target_id for canonical storage fence",
                            )
                        })?;
                    let memory_oid = match required_target.target_kind {
                        CanonicalFenceTargetKind::Memory => target_oid.clone(),
                        CanonicalFenceTargetKind::Version => {
                            let resolved: Option<String> = staged_tx
                                .query_row(
                                    "SELECT memory_id FROM versions WHERE version_id = ?1",
                                    [&required_target.target_id],
                                    |row| row.get(0),
                                )
                                .optional()?;
                            match resolved {
                                Some(memory_id) => OpaqueId::new(memory_id).map_err(|_| {
                                    AuthoritativeFenceError::InvalidProjection(
                                        "invalid memory_id in restored versions table",
                                    )
                                })?,
                                None => target_oid.clone(),
                            }
                        }
                    };
                    let canonical_fence = AuthoritativeCanonicalFence {
                        target_kind: required_target.target_kind,
                        target_id: target_oid,
                        memory_id: memory_oid,
                        d_fence_generation: required_target.d_fence_generation,
                        d_commit_cursor: required_target.d_commit_cursor,
                        i_permission_epoch: required_target.i_permission_epoch,
                        reason_digest: required_target.reason_digest.clone(),
                    };
                    SqliteMemoryStorage::enforce_restored_canonical_fence_in_tx(
                        &mut staged_tx,
                        &canonical_fence,
                    )
                    .map_err(|error| {
                        AuthoritativeFenceError::Integrity(format!(
                            "failed to persist canonical target fence in restored storage: {error:?}"
                        ))
                    })?;
                }

                for required_proj in &gate.required_projections {
                    SqliteMemoryStorage::advance_restored_watermarks_in_tx(
                        &mut staged_tx,
                        required_proj.d_fence_generation,
                        required_proj.d_commit_cursor,
                        required_proj.i_permission_epoch,
                    )
                    .map_err(|error| {
                        AuthoritativeFenceError::Integrity(format!(
                            "failed to advance restored storage watermarks: {error:?}"
                        ))
                    })?;

                    let memory_ids = SqliteMemoryStorage::memory_ids_in_namespace_in_tx(
                        &staged_tx,
                        &required_proj.namespace_key,
                    )
                    .map_err(|error| {
                        AuthoritativeFenceError::Integrity(format!(
                            "failed to enumerate memories in fenced namespace: {error:?}"
                        ))
                    })?;
                    for memory_id in memory_ids {
                        let canonical_fence = AuthoritativeCanonicalFence {
                            target_kind: CanonicalFenceTargetKind::Memory,
                            target_id: memory_id.clone(),
                            memory_id,
                            d_fence_generation: required_proj.d_fence_generation,
                            d_commit_cursor: required_proj.d_commit_cursor,
                            i_permission_epoch: required_proj.i_permission_epoch,
                            reason_digest: required_proj.reason_digest.clone(),
                        };
                        SqliteMemoryStorage::enforce_restored_canonical_fence_in_tx(
                            &mut staged_tx,
                            &canonical_fence,
                        )
                        .map_err(|error| {
                            AuthoritativeFenceError::Integrity(format!(
                                "failed to enforce namespace forget fence on restored storage: {error:?}"
                            ))
                        })?;
                    }
                }

                if let Some(external_anchor) = anchor {
                    SqliteMemoryStorage::bind_effective_restore_anchor_in_tx(
                        &mut staged_tx,
                        external_anchor,
                    )
                    .map_err(|error| {
                        AuthoritativeFenceError::Integrity(format!(
                            "failed to persist restore anchor binding inside staging transaction: {error:?}"
                        ))
                    })?;
                }
            }

            staged_tx.commit().map_err(|error| {
                AuthoritativeFenceError::Integrity(format!(
                    "failed to commit staging UoW transaction: {error:?}"
                ))
            })?;

            let integrity: String =
                staged.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
            if integrity != "ok" {
                return Err(AuthoritativeFenceError::Integrity(integrity));
            }

            let (busy, log_frames, checkpointed_frames): (i64, i64, i64) =
                staged.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?;
            if busy != 0 || (log_frames > 0 && checkpointed_frames < log_frames) {
                return Err(AuthoritativeFenceError::Integrity(format!(
                    "staging wal_checkpoint(TRUNCATE) incomplete: busy={busy} log={log_frames} checkpointed={checkpointed_frames}"
                )));
            }

            staged.close().map_err(|(_, error)| error)?;
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut sidecar = stage.as_os_str().to_os_string();
                sidecar.push(suffix);
                let sidecar_path = PathBuf::from(sidecar);
                if sidecar_path.exists() {
                    return Err(AuthoritativeFenceError::Integrity(format!(
                        "staging left residual sidecar after checkpoint and close: {}",
                        sidecar_path.display()
                    )));
                }
            }
            fs::File::open(&stage)?.sync_all()?;
            Ok(purged)
        })();

        let purged = match result {
            Ok(count) => count,
            Err(error) => {
                remove_db_and_sidecars(&stage);
                return Err(error);
            }
        };

        activate_staged_restore(&stage, live, parent)?;

        tx.rollback()?;
        Ok(purged)
    }
}

impl memory_event_store::publication_fence::PublicationFencePort for AuthoritativeForgetFence {
    fn fence_projection(
        &self,
        namespace_key: &str,
    ) -> Result<
        Option<memory_event_store::publication_fence::FenceProjection>,
        memory_event_store::publication_fence::FenceLookupError,
    > {
        AuthoritativeForgetFence::projection_for(self, namespace_key)
            .map(|projection| {
                projection.map(|projection| {
                    memory_event_store::publication_fence::FenceProjection {
                        d_fence_generation: projection.d_fence_generation,
                        i_permission_epoch: projection.i_permission_epoch,
                    }
                })
            })
            .map_err(|error| match error {
                AuthoritativeFenceError::InvalidProjection(_)
                | AuthoritativeFenceError::NonAuthoritativeIssuer(_) => {
                    memory_event_store::publication_fence::FenceLookupError::Corrupt
                }
                _ => memory_event_store::publication_fence::FenceLookupError::Unavailable,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "authoritative-fence-{name}-{}-{}.db",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn projection(namespace: &str, generation: u64, epoch: u64) -> AuthoritativeFenceProjection {
        AuthoritativeFenceProjection {
            namespace_key: namespace.to_owned(),
            issuer: D_AUTHORITY_ISSUER.to_owned(),
            d_fence_generation: generation,
            d_commit_cursor: generation,
            i_permission_epoch: epoch,
            reason_digest: "digest".to_owned(),
        }
    }

    fn restore_gate(requirements: Vec<AuthoritativeFenceProjection>) -> AuthorityRestoreGate {
        AuthorityRestoreGate {
            required_projections: requirements,
            required_targets: Vec::new(),
        }
    }

    fn target_projection(
        target_kind: CanonicalFenceTargetKind,
        target_id: &str,
        namespace_key: &str,
        generation: u64,
        epoch: u64,
        reason_digest: &str,
    ) -> AuthoritativeTargetFenceProjection {
        AuthoritativeTargetFenceProjection {
            target_kind,
            target_id: target_id.to_owned(),
            namespace_key: namespace_key.to_owned(),
            issuer: D_AUTHORITY_ISSUER.to_owned(),
            d_fence_generation: generation,
            d_commit_cursor: generation,
            i_permission_epoch: epoch,
            reason_digest: reason_digest.to_owned(),
        }
    }

    fn stored_generation(store: &AuthoritativeForgetFence, namespace: &str) -> i64 {
        store
            .connect()
            .unwrap()
            .query_row(
                "SELECT d_fence_generation FROM authoritative_forget_projections
                 WHERE namespace_key=?1",
                [namespace],
                |row| row.get(0),
            )
            .unwrap()
    }

    #[test]
    fn projection_is_idempotent_and_rejects_conflict_and_regression() {
        let path = temp("projection");
        let store = AuthoritativeForgetFence::open(&path).unwrap();
        let p = projection("ns-a", 2, 3);

        assert!(store.apply_projection(&p).is_ok());
        assert!(store.apply_projection(&p).is_ok());

        let mut conflict = p.clone();
        conflict.reason_digest = "other".to_owned();
        assert!(matches!(
            store.apply_projection(&conflict),
            Err(AuthoritativeFenceError::AuthorityConflict(_))
        ));

        assert!(matches!(
            store.apply_projection(&projection("ns-a", 1, 2)),
            Err(AuthoritativeFenceError::AuthorityRegression(_))
        ));

        drop(store);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn restore_gate_rejects_stale_projection_fail_closed() {
        let path = temp("stale");
        let backup = temp("stale-backup");
        let live = temp("stale-live");
        let store = AuthoritativeForgetFence::open(&path).unwrap();
        fs::write(&backup, b"backup").unwrap();
        fs::write(&live, b"live").unwrap();

        let result = store.restore_backup_with_gate(
            &backup,
            &live,
            &restore_gate(vec![projection("ns-a", 1, 1)]),
        );

        assert!(matches!(
            result,
            Err(AuthoritativeFenceError::StaleProjection(_))
        ));
        assert_eq!(fs::read(&live).unwrap(), b"live");

        drop(store);
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(backup);
        let _ = fs::remove_file(live);
    }

    #[test]
    fn restore_gate_purges_fenced_scope_and_preserves_unfenced() {
        let fence_path = temp("restore-fence");
        let backup = temp("restore-backup");
        let live = temp("restore-live");
        let store = AuthoritativeForgetFence::open(&fence_path).unwrap();
        store
            .apply_projection(&projection("ns-secret", 1, 1))
            .unwrap();

        let conn = Connection::open(&backup).unwrap();
        conn.execute_batch(
            "CREATE TABLE accepted_events(event_row INTEGER PRIMARY KEY, scope_json TEXT NOT NULL);
             CREATE TABLE event_payloads(event_row INTEGER PRIMARY KEY, payload TEXT);
             CREATE TABLE compile_outbox(event_row INTEGER PRIMARY KEY, payload TEXT);",
        )
        .unwrap();

        for (id, namespace) in [(1, "ns-secret"), (2, "ns-public")] {
            let scope = serde_json::json!([{
                "scope_id": id,
                "scope_kind": "namespace",
                "namespace_key": namespace
            }]);
            conn.execute(
                "INSERT INTO accepted_events(event_row, scope_json) VALUES (?1, ?2)",
                params![id, scope.to_string()],
            )
            .unwrap();
            conn.execute("INSERT INTO event_payloads(event_row) VALUES (?1)", [id])
                .unwrap();
            conn.execute("INSERT INTO compile_outbox(event_row) VALUES (?1)", [id])
                .unwrap();
        }
        drop(conn);

        let count = store
            .restore_backup_with_gate(
                &backup,
                &live,
                &restore_gate(vec![projection("ns-secret", 1, 1)]),
            )
            .unwrap();
        assert_eq!(count, 1);

        let restored = Connection::open(&live).unwrap();
        let rows: i64 = restored
            .query_row("SELECT COUNT(*) FROM accepted_events", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1);
        let namespace: String = restored
            .query_row(
                "SELECT json_extract(scope_json, '$[0].namespace_key') FROM accepted_events",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(namespace, "ns-public");

        drop(restored);
        drop(store);
        let _ = fs::remove_file(fence_path);
        let _ = fs::remove_file(backup);
        let _ = fs::remove_file(live);
    }

    #[test]
    fn invalid_zero_or_empty_projection_fails_closed() {
        let path = temp("invalid");
        let store = AuthoritativeForgetFence::open(&path).unwrap();

        assert!(matches!(
            store.apply_projection(&projection("", 1, 1)),
            Err(AuthoritativeFenceError::InvalidProjection(_))
        ));
        assert!(matches!(
            store.apply_projection(&projection("ns", 0, 1)),
            Err(AuthoritativeFenceError::InvalidProjection(_))
        ));

        let mut invalid = projection("ns", 1, 1);
        invalid.reason_digest.clear();
        assert!(matches!(
            store.apply_projection(&invalid),
            Err(AuthoritativeFenceError::InvalidProjection(_))
        ));

        drop(store);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn storage_minted_generation_is_rejected() {
        let path = temp("local-mint");
        let store = AuthoritativeForgetFence::open(&path).unwrap();

        let mut locally_minted = projection("ns-a", 1, 1);
        locally_minted.issuer = "storage".to_owned();

        assert!(matches!(
            store.apply_projection(&locally_minted),
            Err(AuthoritativeFenceError::NonAuthoritativeIssuer(_))
        ));

        assert!(!store.is_namespace_fenced("ns-a").unwrap());

        drop(store);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn non_d_issuer_is_rejected_with_explicit_error() {
        let path = temp("non-d-issuer");
        let store = AuthoritativeForgetFence::open(&path).unwrap();

        let mut invalid = projection("ns-a", 1, 1);
        invalid.issuer = "I".to_owned();

        assert!(matches!(
            store.apply_projection(&invalid),
            Err(AuthoritativeFenceError::NonAuthoritativeIssuer(
                "projection was not issued by D"
            ))
        ));

        drop(store);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn generation_regression_is_rejected_and_forward_update_succeeds() {
        let path = temp("generation-monotonic");
        let store = AuthoritativeForgetFence::open(&path).unwrap();

        assert!(store.apply_projection(&projection("ns-a", 5, 5)).is_ok());

        assert!(matches!(
            store.apply_projection(&projection("ns-a", 4, 5)),
            Err(AuthoritativeFenceError::AuthorityRegression(_))
        ));

        assert!(store.apply_projection(&projection("ns-a", 6, 6)).is_ok());

        assert_eq!(stored_generation(&store, "ns-a"), 6);

        drop(store);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn same_namespace_strict_generation_update_succeeds() {
        let path = temp("namespace-update");
        let store = AuthoritativeForgetFence::open(&path).unwrap();

        assert!(store.apply_projection(&projection("ns-a", 1, 1)).is_ok());
        assert!(store.apply_projection(&projection("ns-a", 2, 2)).is_ok());

        assert_eq!(stored_generation(&store, "ns-a"), 2);

        drop(store);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn namespaces_have_independent_authority_sequences() {
        let path = temp("namespace-independent");
        let store = AuthoritativeForgetFence::open(&path).unwrap();

        assert!(store.apply_projection(&projection("ns-a", 9, 9)).is_ok());
        assert!(store.apply_projection(&projection("ns-b", 1, 1)).is_ok());

        assert_eq!(stored_generation(&store, "ns-a"), 9);
        assert_eq!(stored_generation(&store, "ns-b"), 1);

        drop(store);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn restore_gate_checks_every_namespace_before_replacing_live_file() {
        let path = temp("restore-per-namespace");
        let backup = temp("restore-per-namespace-backup");
        let live = temp("restore-per-namespace-live");
        let store = AuthoritativeForgetFence::open(&path).unwrap();

        assert!(store.apply_projection(&projection("ns-a", 9, 9)).is_ok());
        assert!(store.apply_projection(&projection("ns-b", 1, 1)).is_ok());

        fs::write(&backup, b"backup").unwrap();
        fs::write(&live, b"live").unwrap();

        let result = store.restore_backup_with_gate(
            &backup,
            &live,
            &restore_gate(vec![projection("ns-a", 9, 9), projection("ns-b", 2, 2)]),
        );

        assert!(matches!(
            result,
            Err(AuthoritativeFenceError::StaleProjection(_))
        ));

        assert_eq!(fs::read(&live).unwrap(), b"live");

        drop(store);
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(backup);
        let _ = fs::remove_file(live);
    }

    #[test]
    fn same_generation_cursor_regression_is_rejected() {
        let path = temp("cursor-regression");
        let store = AuthoritativeForgetFence::open(&path).unwrap();

        let mut initial = projection("ns-a", 5, 5);
        initial.d_commit_cursor = 10;

        assert!(store.apply_projection(&initial).is_ok());

        let mut regressed = projection("ns-a", 5, 5);
        regressed.d_commit_cursor = 9;

        assert!(matches!(
            store.apply_projection(&regressed),
            Err(AuthoritativeFenceError::AuthorityRegression(_))
        ));

        drop(store);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn recorded_at_is_not_an_authority_ordering_input() {
        let path = temp("recorded-at");
        let store = AuthoritativeForgetFence::open(&path).unwrap();

        assert!(store.apply_projection(&projection("ns-a", 1, 1)).is_ok());

        let conn = store.connect().unwrap();

        conn.execute(
            "UPDATE authoritative_forget_projections
             SET recorded_at='1900-01-01T00:00:00.000Z'
             WHERE namespace_key='ns-a'",
            [],
        )
        .unwrap();

        drop(conn);

        assert!(store.apply_projection(&projection("ns-a", 2, 2)).is_ok());

        drop(store);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn df_06_restore_enforces_target_fence_without_conflating_sibling_target() {
        let fence_path = temp("df-06-fence");
        let backup = temp("df-06-backup");
        let live = temp("df-06-live");

        let store = AuthoritativeForgetFence::open(&fence_path).unwrap();

        store
            .apply_target_projection(&target_projection(
                CanonicalFenceTargetKind::Memory,
                "memory-001",
                "ns-shared",
                1,
                1,
                "digest-memory-001",
            ))
            .unwrap();

        let conn = Connection::open(&backup).unwrap();

        conn.execute_batch(
            "CREATE TABLE accepted_events (
                event_row INTEGER PRIMARY KEY,
                scope_json TEXT NOT NULL,
                envelope_json TEXT NOT NULL
             );
             CREATE TABLE event_payloads (
                event_row INTEGER PRIMARY KEY,
                payload BLOB
             );
             CREATE TABLE compile_outbox (
                event_row INTEGER PRIMARY KEY,
                payload TEXT
             );",
        )
        .unwrap();

        for (event_row, target_id) in [(1_i64, "memory-001"), (2_i64, "memory-002")] {
            let scope = serde_json::json!([{
                "scope_id": event_row,
                "scope_kind": "namespace",
                "namespace_key": "ns-shared"
            }]);

            let envelope = serde_json::json!({
                "source_id": target_id,
                "payload_ref": format!("payload-{target_id}")
            });

            conn.execute(
                "INSERT INTO accepted_events
                 (event_row, scope_json, envelope_json)
                 VALUES (?1, ?2, ?3)",
                params![event_row, scope.to_string(), envelope.to_string()],
            )
            .unwrap();

            conn.execute(
                "INSERT INTO event_payloads(event_row, payload)
                 VALUES (?1, ?2)",
                params![event_row, format!("payload-{target_id}")],
            )
            .unwrap();

            conn.execute(
                "INSERT INTO compile_outbox(event_row, payload)
                 VALUES (?1, ?2)",
                params![event_row, target_id],
            )
            .unwrap();
        }

        drop(conn);

        let purged = store
            .restore_backup_with_gate(
                &backup,
                &live,
                &AuthorityRestoreGate {
                    required_projections: Vec::new(),
                    required_targets: vec![target_projection(
                        CanonicalFenceTargetKind::Memory,
                        "memory-001",
                        "ns-shared",
                        1,
                        1,
                        "digest-memory-001",
                    )],
                },
            )
            .unwrap();

        assert_eq!(purged, 1);

        let restored = Connection::open(&live).unwrap();

        let count: i64 = restored
            .query_row("SELECT COUNT(*) FROM accepted_events", [], |row| row.get(0))
            .unwrap();

        assert_eq!(count, 1);

        let fenced_count: i64 = restored
            .query_row(
                "SELECT COUNT(*)
                 FROM accepted_events
                 WHERE json_extract(envelope_json, '$.source_id') = 'memory-001'",
                [],
                |row| row.get(0),
            )
            .unwrap();

        assert_eq!(fenced_count, 0);

        let sibling_count: i64 = restored
            .query_row(
                "SELECT COUNT(*)
                 FROM accepted_events
                 WHERE json_extract(envelope_json, '$.source_id') = 'memory-002'",
                [],
                |row| row.get(0),
            )
            .unwrap();

        assert_eq!(sibling_count, 1);

        let payload_count: i64 = restored
            .query_row("SELECT COUNT(*) FROM event_payloads", [], |row| row.get(0))
            .unwrap();

        let outbox_count: i64 = restored
            .query_row("SELECT COUNT(*) FROM compile_outbox", [], |row| row.get(0))
            .unwrap();

        assert_eq!(payload_count, 1);
        assert_eq!(outbox_count, 1);

        drop(restored);

        assert!(store
            .is_target_fenced(CanonicalFenceTargetKind::Memory, "memory-001")
            .unwrap());

        assert!(!store
            .is_target_fenced(CanonicalFenceTargetKind::Memory, "memory-002")
            .unwrap());

        let conn = store.connect().unwrap();
        let stored_generation: i64 = conn
            .query_row(
                "SELECT d_fence_generation FROM authoritative_target_fences
                 WHERE target_kind='Memory' AND target_id='memory-001'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored_generation, 1);
        drop(conn);

        drop(store);

        let _ = fs::remove_file(fence_path);
        let _ = fs::remove_file(backup);
        let _ = fs::remove_file(live);
    }

    #[test]
    fn sc13_restore_rejects_partial_namespace_gate_without_modifying_live() {
        let fence_path = temp("sc13-partial-ns-fence");
        let backup = temp("sc13-partial-ns-backup");
        let live = temp("sc13-partial-ns-live");

        let store = AuthoritativeForgetFence::open(&fence_path).unwrap();
        store.apply_projection(&projection("ns-a", 1, 1)).unwrap();
        store.apply_projection(&projection("ns-b", 1, 1)).unwrap();

        let backup_conn = Connection::open(&backup).unwrap();
        backup_conn
            .execute_batch(
                "CREATE TABLE accepted_events (event_row INTEGER PRIMARY KEY, scope_json TEXT NOT NULL);",
            )
            .unwrap();
        backup_conn
            .execute(
                r#"INSERT INTO accepted_events(event_row, scope_json) VALUES (1, '[{"namespace_key":"ns-a"}]')"#,
                [],
            )
            .unwrap();
        drop(backup_conn);

        std::fs::write(&live, b"live-before-sentinel").unwrap();

        let result = store.restore_backup_with_gate(
            &backup,
            &live,
            &restore_gate(vec![projection("ns-b", 1, 1)]),
        );
        assert!(matches!(
            result,
            Err(AuthoritativeFenceError::StaleProjection(_))
        ));
        assert_eq!(std::fs::read(&live).unwrap(), b"live-before-sentinel");

        let _ = std::fs::remove_file(&fence_path);
        let _ = std::fs::remove_file(&backup);
        let _ = std::fs::remove_file(&live);
    }

    #[test]
    fn sc13_restore_rejects_partial_target_gate_without_modifying_live() {
        let fence_path = temp("sc13-partial-target-fence");
        let backup = temp("sc13-partial-target-backup");
        let live = temp("sc13-partial-target-live");

        let store = AuthoritativeForgetFence::open(&fence_path).unwrap();
        store
            .apply_target_projection(&target_projection(
                CanonicalFenceTargetKind::Memory,
                "memory-a",
                "ns-shared",
                1,
                1,
                "digest-memory-a",
            ))
            .unwrap();
        store
            .apply_target_projection(&target_projection(
                CanonicalFenceTargetKind::Memory,
                "memory-b",
                "ns-shared",
                1,
                1,
                "digest-memory-b",
            ))
            .unwrap();

        std::fs::write(&backup, b"backup-sentinel").unwrap();
        std::fs::write(&live, b"live-target-sentinel").unwrap();

        let result = store.restore_backup_with_gate(
            &backup,
            &live,
            &AuthorityRestoreGate {
                required_projections: Vec::new(),
                required_targets: vec![target_projection(
                    CanonicalFenceTargetKind::Memory,
                    "memory-b",
                    "ns-shared",
                    1,
                    1,
                    "digest-memory-b",
                )],
            },
        );
        assert!(matches!(
            result,
            Err(AuthoritativeFenceError::StaleProjection(_))
        ));
        assert_eq!(std::fs::read(&live).unwrap(), b"live-target-sentinel");

        let _ = std::fs::remove_file(&fence_path);
        let _ = std::fs::remove_file(&backup);
        let _ = std::fs::remove_file(&live);
    }

    #[test]
    fn restore_gate_rejects_gate_without_requirements() {
        let fence_path = temp("no-requirements-fence");
        let backup = temp("no-requirements-backup");
        let live = temp("no-requirements-live");

        let store = AuthoritativeForgetFence::open(&fence_path).unwrap();
        fs::write(&backup, b"backup").unwrap();
        fs::write(&live, b"live").unwrap();

        let result = store.restore_backup_with_gate(
            &backup,
            &live,
            &AuthorityRestoreGate {
                required_projections: Vec::new(),
                required_targets: Vec::new(),
            },
        );

        assert!(matches!(
            result,
            Err(AuthoritativeFenceError::StaleProjection(
                "restore gate has no requirements"
            ))
        ));
        assert_eq!(fs::read(&live).unwrap(), b"live");

        drop(store);
        let _ = fs::remove_file(fence_path);
        let _ = fs::remove_file(backup);
        let _ = fs::remove_file(live);
    }

    #[test]
    fn restore_gate_rejects_required_target_absent_from_store() {
        let fence_path = temp("required-target-missing-fence");
        let backup = temp("required-target-missing-backup");
        let live = temp("required-target-missing-live");

        let store = AuthoritativeForgetFence::open(&fence_path).unwrap();
        fs::write(&backup, b"backup").unwrap();
        fs::write(&live, b"live").unwrap();

        let result = store.restore_backup_with_gate(
            &backup,
            &live,
            &AuthorityRestoreGate {
                required_projections: Vec::new(),
                required_targets: vec![target_projection(
                    CanonicalFenceTargetKind::Memory,
                    "memory-404",
                    "ns-shared",
                    1,
                    1,
                    "digest-memory-404",
                )],
            },
        );

        assert!(matches!(
            result,
            Err(AuthoritativeFenceError::StaleProjection(
                "required canonical target projection is missing"
            ))
        ));
        assert_eq!(fs::read(&live).unwrap(), b"live");

        drop(store);
        let _ = fs::remove_file(fence_path);
        let _ = fs::remove_file(backup);
        let _ = fs::remove_file(live);
    }

    fn version_restore_fixture(
        label: &str,
    ) -> (PathBuf, PathBuf, PathBuf, AuthoritativeForgetFence) {
        let fence_path = temp(&format!("{label}-fence"));
        let backup = temp(&format!("{label}-backup"));
        let live = temp(&format!("{label}-live"));

        let store = AuthoritativeForgetFence::open(&fence_path).unwrap();
        store
            .apply_target_projection(&target_projection(
                CanonicalFenceTargetKind::Version,
                "version-001",
                "ns-versions",
                1,
                1,
                "digest-version-001",
            ))
            .unwrap();

        let conn = Connection::open(&backup).unwrap();
        conn.execute_batch(
            "CREATE TABLE accepted_events (
                event_row INTEGER PRIMARY KEY,
                scope_json TEXT NOT NULL,
                envelope_json TEXT NOT NULL
             );
             CREATE TABLE event_payloads (event_row INTEGER PRIMARY KEY, payload BLOB);
             CREATE TABLE compile_outbox (event_row INTEGER PRIMARY KEY, payload TEXT);",
        )
        .unwrap();

        // Two versions of one memory in one namespace: fencing one must not
        // disturb the other, so the sibling event is the boundary witness.
        for (event_row, version_id) in [(1_i64, "version-001"), (2_i64, "version-002")] {
            let scope = serde_json::json!([{
                "scope_id": event_row,
                "scope_kind": "namespace",
                "namespace_key": "ns-versions"
            }]);

            let envelope = serde_json::json!({
                "source_id": version_id,
                "payload_ref": format!("payload-{version_id}")
            });

            conn.execute(
                "INSERT INTO accepted_events (event_row, scope_json, envelope_json)
                 VALUES (?1, ?2, ?3)",
                params![event_row, scope.to_string(), envelope.to_string()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO event_payloads(event_row, payload) VALUES (?1, ?2)",
                params![event_row, format!("payload-{version_id}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO compile_outbox(event_row, payload) VALUES (?1, ?2)",
                params![event_row, version_id],
            )
            .unwrap();
        }
        drop(conn);

        (fence_path, backup, live, store)
    }

    fn version_restore_gate() -> AuthorityRestoreGate {
        AuthorityRestoreGate {
            required_projections: Vec::new(),
            required_targets: vec![target_projection(
                CanonicalFenceTargetKind::Version,
                "version-001",
                "ns-versions",
                1,
                1,
                "digest-version-001",
            )],
        }
    }

    #[test]
    fn restore_purges_version_target_fence_and_blocks_resurrection() {
        let (fence_path, backup, live, store) = version_restore_fixture("version-purge");

        let purged = store
            .restore_backup_with_gate(&backup, &live, &version_restore_gate())
            .unwrap();

        assert_eq!(purged, 1, "the fenced version's event must be purged");

        let restored = Connection::open(&live).unwrap();
        let resurrected: i64 = restored
            .query_row(
                "SELECT COUNT(*) FROM accepted_events
                 WHERE json_extract(envelope_json, '$.source_id') = 'version-001'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(resurrected, 0, "a fenced version must not come back");

        drop(restored);
        drop(store);

        let _ = fs::remove_file(fence_path);
        let _ = fs::remove_file(backup);
        let _ = fs::remove_file(live);
    }

    #[test]
    fn restore_gate_accepts_required_target_covered_by_store() {
        let fence_path = temp("required-target-covered-fence");
        let backup = temp("required-target-covered-backup");
        let live = temp("required-target-covered-live");

        let store = AuthoritativeForgetFence::open(&fence_path).unwrap();
        let required = target_projection(
            CanonicalFenceTargetKind::Memory,
            "memory-001",
            "ns-shared",
            1,
            1,
            "digest-memory-001",
        );
        store.apply_target_projection(&required).unwrap();

        let conn = Connection::open(&backup).unwrap();
        conn.execute_batch(
            "CREATE TABLE accepted_events (
                event_row INTEGER PRIMARY KEY,
                scope_json TEXT NOT NULL,
                envelope_json TEXT NOT NULL
             );
             CREATE TABLE event_payloads (event_row INTEGER PRIMARY KEY, payload BLOB);
             CREATE TABLE compile_outbox (event_row INTEGER PRIMARY KEY, payload TEXT);",
        )
        .unwrap();
        let scope = serde_json::json!([{
            "scope_id": 1,
            "scope_kind": "namespace",
            "namespace_key": "ns-shared"
        }]);
        let envelope = serde_json::json!({
            "source_id": "memory-001",
            "payload_ref": "payload-memory-001"
        });
        conn.execute(
            "INSERT INTO accepted_events (event_row, scope_json, envelope_json)
             VALUES (1, ?1, ?2)",
            params![scope.to_string(), envelope.to_string()],
        )
        .unwrap();
        conn.execute("INSERT INTO event_payloads (event_row) VALUES (1)", [])
            .unwrap();
        conn.execute("INSERT INTO compile_outbox (event_row) VALUES (1)", [])
            .unwrap();
        drop(conn);

        let purged = store
            .restore_backup_with_gate(
                &backup,
                &live,
                &AuthorityRestoreGate {
                    required_projections: Vec::new(),
                    required_targets: vec![required],
                },
            )
            .unwrap();

        assert_eq!(purged, 1);

        let restored = Connection::open(&live).unwrap();
        let rows: i64 = restored
            .query_row("SELECT COUNT(*) FROM accepted_events", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 0);
        drop(restored);

        drop(store);
        let _ = fs::remove_file(fence_path);
        let _ = fs::remove_file(backup);
        let _ = fs::remove_file(live);
    }

    #[test]
    fn restore_version_target_fence_preserves_sibling_version() {
        let (fence_path, backup, live, store) = version_restore_fixture("version-sibling");

        let purged = store
            .restore_backup_with_gate(&backup, &live, &version_restore_gate())
            .unwrap();

        // Exactly one, so the purge cannot have widened to the whole namespace.
        assert_eq!(purged, 1);

        let restored = Connection::open(&live).unwrap();
        let sibling: i64 = restored
            .query_row(
                "SELECT COUNT(*) FROM accepted_events
                 WHERE json_extract(envelope_json, '$.source_id') = 'version-002'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(sibling, 1, "the sibling version must still be restored");

        let sibling_payload: i64 = restored
            .query_row(
                "SELECT COUNT(*)
                 FROM event_payloads
                 WHERE event_row IN (
                     SELECT event_row FROM accepted_events
                     WHERE json_extract(envelope_json, '$.source_id') = 'version-002'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(sibling_payload, 1);

        let sibling_outbox: i64 = restored
            .query_row(
                "SELECT COUNT(*)
                 FROM compile_outbox
                 WHERE event_row IN (
                     SELECT event_row FROM accepted_events
                     WHERE json_extract(envelope_json, '$.source_id') = 'version-002'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(sibling_outbox, 1);

        drop(restored);
        drop(store);

        let _ = fs::remove_file(fence_path);
        let _ = fs::remove_file(backup);
        let _ = fs::remove_file(live);
    }

    #[test]
    fn restore_enforces_namespace_fence_even_when_target_fence_exists_in_same_namespace() {
        use memory_domain::{Memory, MemoryLifecycle, ScopeKind, ScopeRef};
        use memory_storage::MemoryStorage;

        let fence_path = temp("ns-and-target-fence");
        let backup = temp("ns-and-target-backup");
        let live = temp("ns-and-target-live");

        let scope_ns = ScopeRef {
            scope_id: OpaqueId::new("scope-ns-shared").unwrap(),
            scope_kind: ScopeKind::Project,
            namespace_key: "ns-shared".into(),
        };

        // Seed backup with both EventStore tables and Storage memories (`mem-targeted` + `mem-other`) in `ns-shared`.
        {
            let mut storage = SqliteMemoryStorage::open(&backup).unwrap();
            for mem_id in ["mem-targeted", "mem-other"] {
                let mem = Memory::from_parts_unchecked(
                    OpaqueId::new(mem_id).unwrap(),
                    "semantic".into(),
                    vec![scope_ns.clone()],
                    None,
                    MemoryLifecycle::Active,
                    "default".into(),
                    "normal".into(),
                    "2026-12-11T00:00:00Z".into(),
                    "2026-12-11T00:00:00Z".into(),
                );
                storage
                    .create_memory(mem, std::slice::from_ref(&scope_ns))
                    .unwrap();
            }
            drop(storage);

            let conn = Connection::open(&backup).unwrap();
            conn.execute_batch(
                "CREATE TABLE accepted_events (
                    event_row INTEGER PRIMARY KEY,
                    scope_json TEXT NOT NULL,
                    envelope_json TEXT NOT NULL
                 );
                 CREATE TABLE event_payloads (event_row INTEGER PRIMARY KEY, payload BLOB);
                 CREATE TABLE compile_outbox (event_row INTEGER PRIMARY KEY, payload TEXT);
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )
            .unwrap();
            let scope_json = serde_json::to_string(&vec![scope_ns.clone()]).unwrap();
            for (row, id) in [(1i64, "mem-targeted"), (2i64, "mem-other")] {
                let env = serde_json::json!({
                    "source_id": id,
                    "payload_ref": format!("payload-{id}")
                });
                conn.execute(
                    "INSERT INTO accepted_events(event_row, scope_json, envelope_json) VALUES (?1, ?2, ?3)",
                    params![row, &scope_json, env.to_string()],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO event_payloads(event_row, payload) VALUES (?1, ?2)",
                    params![row, format!("payload-{id}")],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO compile_outbox(event_row, payload) VALUES (?1, ?2)",
                    params![row, id],
                )
                .unwrap();
            }
        }

        let store = AuthoritativeForgetFence::open(&fence_path).unwrap();
        let target_proj = target_projection(
            CanonicalFenceTargetKind::Memory,
            "mem-targeted",
            "ns-shared",
            1,
            1,
            "digest-target",
        );
        let ns_proj = projection("ns-shared", 2, 2);
        store.apply_target_projection(&target_proj).unwrap();
        store.apply_projection(&ns_proj).unwrap();

        let gate = AuthorityRestoreGate {
            required_projections: vec![ns_proj],
            required_targets: vec![target_proj],
        };
        let purged = store
            .restore_backup_with_gate(&backup, &live, &gate)
            .unwrap();
        assert_eq!(purged, 2);

        let restored = SqliteMemoryStorage::open(&live).unwrap();
        assert!(restored
            .is_canonical_target_fenced(CanonicalFenceTargetKind::Memory, "mem-targeted")
            .unwrap());
        assert!(
            restored
                .is_canonical_target_fenced(CanonicalFenceTargetKind::Memory, "mem-other")
                .unwrap(),
            "non-targeted memory in fenced namespace must also be fenced in Storage"
        );
        assert!(restored
            .read_memory(
                &OpaqueId::new("mem-other").unwrap(),
                std::slice::from_ref(&scope_ns)
            )
            .unwrap()
            .is_none());

        drop(restored);
        drop(store);
        remove_db_and_sidecars(&fence_path);
        remove_db_and_sidecars(&backup);
        remove_db_and_sidecars(&live);
    }

    #[test]
    fn failed_activation_preserves_uncheckpointed_live_wal_frames() {
        let dir = std::env::temp_dir().join(format!(
            "authoritative-fence-wal-preserve-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let live = dir.join("live.db");
        let missing_stage = dir.join(".live.db.missing-stage.tmp");

        // Create a live WAL-mode DB with committed-but-uncheckpointed WAL frames.
        // Keep the connection open (idle, no active transaction) so SQLite does not
        // auto-checkpoint and delete the WAL on last-connection close, while still
        // allowing `PRAGMA wal_checkpoint(TRUNCATE)` to checkpoint cleanly.
        let conn = Connection::open(&live).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE committed_items (id INTEGER PRIMARY KEY, val TEXT NOT NULL);
             INSERT INTO committed_items(id, val) VALUES (1, 'alpha'), (2, 'beta');",
        )
        .unwrap();

        let mut wal_os = live.as_os_str().to_os_string();
        wal_os.push("-wal");
        let wal_path = PathBuf::from(wal_os);
        assert!(
            fs::metadata(&wal_path)
                .map(|m| m.len() > 0)
                .unwrap_or(false),
            "precondition: live-wal must contain committed uncheckpointed frames"
        );

        // Case 1: fs::rename fails AFTER checkpoint + live sidecar removal (missing stage).
        // Because live was checkpointed before sidecar removal, all committed rows survive.
        let err = activate_staged_restore(&missing_stage, &live, &dir)
            .expect_err("missing stage must fail fs::rename");
        assert!(matches!(err, AuthoritativeFenceError::Io(_)));
        drop(conn);

        let reopened = Connection::open(&live).unwrap();
        let rows: Vec<(i64, String)> = {
            let mut stmt = reopened
                .prepare("SELECT id, val FROM committed_items ORDER BY id")
                .unwrap();
            stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        assert_eq!(
            rows,
            vec![(1, "alpha".to_owned()), (2, "beta".to_owned())],
            "all committed WAL rows must be preserved after failed fs::rename"
        );

        // Case 2 (Unix): read-only parent directory prevents sidecar unlink / rename.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Write another uncheckpointed WAL row while keeping `reopened` idle-open.
            reopened
                .execute_batch(
                    "PRAGMA journal_mode = WAL;
                     PRAGMA wal_autocheckpoint = 0;
                     INSERT INTO committed_items(id, val) VALUES (3, 'gamma');",
                )
                .unwrap();
            assert!(
                fs::metadata(&wal_path)
                    .map(|m| m.len() > 0)
                    .unwrap_or(false),
                "precondition: live-wal must contain committed uncheckpointed frame for gamma"
            );

            let stage = dir.join(".live.db.ro-stage.tmp");
            fs::write(&stage, b"staged").unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();

            let ro_result = activate_staged_restore(&stage, &live, &dir);
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
            let _ = fs::remove_file(&stage);
            drop(reopened);

            assert!(
                matches!(ro_result, Err(AuthoritativeFenceError::Io(_))),
                "read-only parent directory must fail activation closed"
            );

            let reopened2 = Connection::open(&live).unwrap();
            let rows: Vec<(i64, String)> = {
                let mut stmt = reopened2
                    .prepare("SELECT id, val FROM committed_items ORDER BY id")
                    .unwrap();
                stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                    .unwrap()
                    .map(|r| r.unwrap())
                    .collect()
            };
            assert_eq!(
                rows,
                vec![
                    (1, "alpha".to_owned()),
                    (2, "beta".to_owned()),
                    (3, "gamma".to_owned()),
                ],
                "all committed WAL rows must be preserved when parent dir is read-only"
            );
        }
        #[cfg(not(unix))]
        drop(reopened);

        let _ = fs::remove_dir_all(&dir);
    }
}
