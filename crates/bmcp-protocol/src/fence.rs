//! D/H Forget-Fence currentness gate and 6-step NFKC namespace normalization.
//!
//! Converged with `owner-snapshot-namespace-and-fence-currentness-contract.md`
//! and `bmcp.recovery-join-1.0.2.schema.json`:
//! - Wire generations strictly forbid leading zeros (`^(0|[1-9][0-9]*)$`) and
//!   are bounded by `i64::MAX` (`2^63 - 1`).
//! - Preserves distinct `FenceStatus::Current`, `FenceStatus::Stale`, and
//!   `FenceStatus::Invalid` (never folds `Stale` into `Invalid`).
//! - 6-step NFKC namespace normalization folds fullwidth ASCII (`Ａ == A`),
//!   rejects percent-encoded slashes (`%2F`/`%2f`), fullwidth solidus (`U+FF0F`),
//!   empty segments, traversal (`..`), and control/BiDi characters.
//! - Single-read atomic state version + independent authority/key revocation check.

use crate::auth::{EnvelopeSignatureVerifier, RevocationStatus};
use std::fmt;

pub const MAX_FENCE_GENERATION: u64 = i64::MAX as u64;

/// Distinct tri-state fence evaluation result (`STALE` is never folded into `INVALID`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceStatus {
    Current,
    Stale,
    Invalid,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FenceError {
    EmptyNamespace,
    ForbiddenPercentEncodedSlash,
    ForbiddenFullwidthSolidus,
    ForbiddenControlOrBidi,
    ForbiddenPathTraversal,
    NamespaceTooLong,
    InvalidCanonicalCounter(&'static str),
    CounterExceedsI64Max(&'static str),
    MissingRequiredBinding(&'static str),
    AuthorityRevoked(String),
    KeyRevoked(String),
    StateVersionMismatch { expected: u64, observed: u64 },
    InstalledGenerationMismatch { expected: u64, observed: u64 },
}

impl fmt::Display for FenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyNamespace => write!(f, "fence namespace must not be empty"),
            Self::ForbiddenPercentEncodedSlash => {
                write!(f, "fence namespace forbids percent-encoded slash (%2F)")
            }
            Self::ForbiddenFullwidthSolidus => {
                write!(f, "fence namespace forbids fullwidth solidus (U+FF0F)")
            }
            Self::ForbiddenControlOrBidi => {
                write!(f, "fence namespace forbids control or BiDi/tag characters")
            }
            Self::ForbiddenPathTraversal => {
                write!(f, "fence namespace forbids '.' or '..' path segments")
            }
            Self::NamespaceTooLong => write!(f, "fence namespace exceeds 256 bytes"),
            Self::InvalidCanonicalCounter(field) => {
                write!(
                    f,
                    "{field}: must match ^(0|[1-9][0-9]*)$ without leading zeros"
                )
            }
            Self::CounterExceedsI64Max(field) => {
                write!(f, "{field}: exceeds i64::MAX (2^63 - 1)")
            }
            Self::MissingRequiredBinding(field) => {
                write!(f, "missing required fence binding: {field}")
            }
            Self::AuthorityRevoked(id) => write!(f, "fence issuer_authority_id not active: {id}"),
            Self::KeyRevoked(id) => write!(f, "fence issuer_key_id not active: {id}"),
            Self::StateVersionMismatch { expected, observed } => write!(
                f,
                "fence_state_version mismatch: expected={expected}, observed={observed}"
            ),
            Self::InstalledGenerationMismatch { expected, observed } => write!(
                f,
                "installed_generation mismatch: expected={expected}, observed={observed}"
            ),
        }
    }
}

impl std::error::Error for FenceError {}

/// Parse a canonical unsigned decimal counter (`^(0|[1-9][0-9]*)$`) bounded by `2^63 - 1`.
pub fn parse_canonical_fence_u64(raw: &str, field: &'static str) -> Result<u64, FenceError> {
    if raw.is_empty() {
        return Err(FenceError::InvalidCanonicalCounter(field));
    }
    if raw != "0" && raw.starts_with('0') {
        return Err(FenceError::InvalidCanonicalCounter(field));
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FenceError::InvalidCanonicalCounter(field));
    }
    let parsed: u64 = raw
        .parse()
        .map_err(|_| FenceError::CounterExceedsI64Max(field))?;
    if parsed > MAX_FENCE_GENERATION {
        return Err(FenceError::CounterExceedsI64Max(field));
    }
    Ok(parsed)
}

fn contains_percent_encoded_slash(s: &str) -> bool {
    s.as_bytes()
        .windows(3)
        .any(|window| window[0] == b'%' && window[1] == b'2' && matches!(window[2], b'F' | b'f'))
}

/// 6-step NFKC namespace normalization for D/H fence namespaces:
/// 1. Reject raw `%2F` / `%2f` percent-encoded slashes and raw `U+FF0F` (fullwidth solidus).
/// 2. Reject ASCII control characters, BiDi overrides/isolates, and Unicode Tag characters.
/// 3. Apply NFKC compatibility folding for fullwidth ASCII forms (`U+FF01..=U+FF5E` -> `U+0021..=U+007E`,
///    excluding `U+FF0F` already rejected in step 1, plus `U+3000` -> space).
///    Re-run the `%2F` / `%2f` check after folding so fullwidth `%2F` cannot bypass Step 1.
/// 4. Trim leading/trailing ASCII whitespace and reject empty or `> 256` byte results.
/// 5. Split on `/`, rejecting empty segments, `.`, or `..` traversal segments.
/// 6. Rejoin canonical segments with single `/`.
pub fn normalize_fence_namespace(raw: &str) -> Result<String, FenceError> {
    // Step 1: Reject percent-encoded slash and fullwidth solidus before folding.
    if contains_percent_encoded_slash(raw) {
        return Err(FenceError::ForbiddenPercentEncodedSlash);
    }
    if raw.contains('\u{FF0F}') {
        return Err(FenceError::ForbiddenFullwidthSolidus);
    }

    // Step 2 & 3: Reject control/BiDi/Unicode-Tag chars and fold NFKC fullwidth ASCII.
    let mut folded = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let code = ch as u32;
        if is_forbidden_control_or_bidi(ch) {
            return Err(FenceError::ForbiddenControlOrBidi);
        }
        if (0xFF01..=0xFF5E).contains(&code) {
            // Fullwidth ASCII variants (e.g., U+FF21 'Ａ' -> 'A').
            // U+FF0F ('／') was already rejected above.
            let ascii = (code - 0xFEE0) as u8 as char;
            folded.push(ascii);
        } else if ch == '\u{3000}' {
            folded.push(' ');
        } else {
            folded.push(ch);
        }
    }
    if contains_percent_encoded_slash(&folded) {
        return Err(FenceError::ForbiddenPercentEncodedSlash);
    }

    // Step 4: Trim and enforce length bounds.
    let trimmed = folded.trim();
    if trimmed.is_empty() {
        return Err(FenceError::EmptyNamespace);
    }
    if trimmed.len() > 256 {
        return Err(FenceError::NamespaceTooLong);
    }

    // Step 5 & 6: Segment validation and canonical join.
    let mut segments = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(FenceError::ForbiddenPathTraversal);
        }
        segments.push(segment);
    }

    Ok(segments.join("/"))
}

pub fn is_forbidden_control_or_bidi(ch: char) -> bool {
    let code = ch as u32;
    ch.is_control()
        || (0x202A..=0x202E).contains(&code)
        || (0x2066..=0x2069).contains(&code)
        || (0xE0000..=0xE007F).contains(&code)
}

/// Atomic single-read fence authority snapshot for currentness evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AtomicFenceStateSnapshot {
    pub normalized_namespace: String,
    pub installed_generation: u64,
    pub fence_state_version: u64,
}

/// Wire proof inputs for [`FenceCurrentnessGate::evaluate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FenceCurrentnessInput<'a> {
    pub namespace: &'a str,
    pub captured_generation: &'a str,
    pub installed_generation: &'a str,
    pub fence_state_version: &'a str,
    pub issuer_authority_id: &'a str,
    pub issuer_key_id: &'a str,
}

/// D/H Fence Currentness Gate enforcing NFKC namespace normalization,
/// `installed >= captured <= 2^63-1`, atomic state-version binding, and
/// authority/key revocation checks.
pub struct FenceCurrentnessGate;

impl FenceCurrentnessGate {
    /// Evaluate fence currentness returning a distinct [`FenceStatus`]:
    /// - `Invalid` (with `Err`) on malformed namespace, leading-zero counters,
    ///   `> i64::MAX`, missing bindings, revoked authority/key, or mismatched
    ///   `fence_state_version` or `installed_generation > snapshot.installed_generation`.
    /// - `Ok(FenceStatus::Stale)` when `installed < captured` or when the
    ///   authoritative snapshot has advanced beyond `installed`.
    /// - `Ok(FenceStatus::Current)` when `installed >= captured` and matches
    ///   the atomic snapshot's `installed_generation` and `fence_state_version`.
    pub fn evaluate(
        input: &FenceCurrentnessInput<'_>,
        snapshot: &AtomicFenceStateSnapshot,
        verifier: &dyn EnvelopeSignatureVerifier,
    ) -> Result<FenceStatus, FenceError> {
        let norm_ns = normalize_fence_namespace(input.namespace)?;
        if norm_ns != snapshot.normalized_namespace {
            return Err(FenceError::MissingRequiredBinding("namespace_mismatch"));
        }

        if input.issuer_authority_id.trim().is_empty() {
            return Err(FenceError::MissingRequiredBinding("issuer_authority_id"));
        }
        if input.issuer_key_id.trim().is_empty() {
            return Err(FenceError::MissingRequiredBinding("issuer_key_id"));
        }

        let captured = parse_canonical_fence_u64(input.captured_generation, "captured_generation")?;
        let installed =
            parse_canonical_fence_u64(input.installed_generation, "installed_generation")?;
        let state_version =
            parse_canonical_fence_u64(input.fence_state_version, "fence_state_version")?;

        if verifier.check_authority_revocation(input.issuer_authority_id)
            != RevocationStatus::Active
        {
            return Err(FenceError::AuthorityRevoked(
                input.issuer_authority_id.to_owned(),
            ));
        }
        if verifier.check_key_revocation(input.issuer_key_id) != RevocationStatus::Active {
            return Err(FenceError::KeyRevoked(input.issuer_key_id.to_owned()));
        }

        if state_version != snapshot.fence_state_version {
            return Err(FenceError::StateVersionMismatch {
                expected: snapshot.fence_state_version,
                observed: state_version,
            });
        }

        if installed > snapshot.installed_generation {
            return Err(FenceError::InstalledGenerationMismatch {
                expected: snapshot.installed_generation,
                observed: installed,
            });
        }

        if installed < captured
            || snapshot.installed_generation < captured
            || installed < snapshot.installed_generation
        {
            return Ok(FenceStatus::Stale);
        }

        debug_assert_eq!(installed, snapshot.installed_generation);
        Ok(FenceStatus::Current)
    }
}
