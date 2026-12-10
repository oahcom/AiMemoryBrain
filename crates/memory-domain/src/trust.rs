//! Provenance, content trust, taint semantics, data-plane isolation, and
//! four-axis confidence primitives.
//!
//! These are domain-owned concepts. They deliberately contain no IO,
//! cryptographic implementation, transport dependency, or runtime wiring.
//!
//! Trust and taint are independent:
//! - `ContentTrust` describes the verification state of content.
//! - `TaintSet` records whether content originates from or derives from
//!   untrusted input.
//!
//! A transformation is never a verification operation. In particular,
//! serializing, reading, indexing, compressing, summarizing, projecting,
//! caching, or forwarding content cannot upgrade its `ContentTrust` or clear
//! its `TaintSet`.

use serde::{Deserialize, Serialize};

use crate::{is_sha256_hex, DomainError};

/// Validated 64-character lowercase hexadecimal SHA-256 content digest.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ContentDigest(String);

impl ContentDigest {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        if !is_sha256_hex(&value) {
            return Err(DomainError::InvalidCanonicalCommitField("content_digest"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ContentDigest {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ContentDigest> for String {
    fn from(value: ContentDigest) -> Self {
        value.0
    }
}

/// Identifies the kind of object to which a provenance record is bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProvenanceBindingKind {
    /// The provenance record is bound to one protocol message.
    Message,
    /// The provenance record is bound to one memory candidate.
    Candidate,
}

/// Describes the result of signature or integrity verification.
///
/// `Verified` is an assertion supplied by the trusted verification boundary.
/// This enum does not itself perform cryptographic verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProvenanceVerificationStatus {
    /// A trusted verification boundary reports successful verification.
    Verified,
    /// Verification was not performed or its result is unavailable.
    Unchecked,
    /// Verification was performed and failed.
    Invalid,
}

/// Coarse provenance classification.
///
/// This is descriptive metadata, not an authorization decision.
/// `UnauthenticatedExternal` and `Unknown` sources can never escalate to
/// `ContentTrust::Trusted`, even if a caller supplies `Verified`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProvenanceSourceLevel {
    /// A locally authored or locally controlled source.
    Local,
    /// An authenticated external source.
    AuthenticatedExternal,
    /// An external source without a verified identity.
    UnauthenticatedExternal,
    /// A source whose identity or classification is unknown.
    Unknown,
}

/// Validation failures for a provenance record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProvenanceRecordError {
    EmptySourceSubject,
    EmptyBindingId,
    MissingVerificationReference,
    EmptyVerificationReference,
    UntrustedSourceLevel,
    UnverifiedSignatureStatus,
    InvalidContentDigest,
}

impl std::fmt::Display for ProvenanceRecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ProvenanceRecordError {}

/// Wire-level provenance metadata bound to one message or memory candidate.
///
/// Deserialization validates all required fields and rejects unknown fields.
/// Use [`VerifiedProvenanceRecord::verify`] to obtain a sealed verified record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProvenanceRecord {
    /// Stable identifier of the entity that supplied the content.
    pub source_subject: String,

    /// Explicit classification of the source.
    pub source_level: ProvenanceSourceLevel,

    /// Explicit verification result; never inferred from missing metadata.
    pub signature_status: ProvenanceVerificationStatus,

    /// Reference to the signature or integrity-verification artifact.
    ///
    /// Required for `Verified` and `Invalid`; may be absent for `Unchecked`.
    pub signature_ref: Option<String>,

    /// Kind of object to which this record is bound.
    pub binding_kind: ProvenanceBindingKind,

    /// Stable identifier of the bound message or candidate.
    pub binding_id: String,

    /// Optional SHA-256 digest of the bound content payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<ContentDigest>,
}

/// Alias naming the wire-level unverified provenance record explicitly.
pub type UnverifiedProvenanceRecord = ProvenanceRecord;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvenanceRecordWire {
    source_subject: String,
    source_level: ProvenanceSourceLevel,
    signature_status: ProvenanceVerificationStatus,
    signature_ref: Option<String>,
    binding_kind: ProvenanceBindingKind,
    binding_id: String,
    #[serde(default)]
    content_digest: Option<ContentDigest>,
}

impl<'de> Deserialize<'de> for ProvenanceRecord {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = ProvenanceRecordWire::deserialize(deserializer)?;
        let record = Self {
            source_subject: wire.source_subject,
            source_level: wire.source_level,
            signature_status: wire.signature_status,
            signature_ref: wire.signature_ref,
            binding_kind: wire.binding_kind,
            binding_id: wire.binding_id,
            content_digest: wire.content_digest,
        };
        record
            .validate()
            .map_err(|err| serde::de::Error::custom(format!("invalid provenance record: {err}")))?;
        Ok(record)
    }
}

impl ProvenanceRecord {
    pub fn validate(&self) -> Result<(), ProvenanceRecordError> {
        if self.source_subject.trim().is_empty() {
            return Err(ProvenanceRecordError::EmptySourceSubject);
        }

        if self.binding_id.trim().is_empty() {
            return Err(ProvenanceRecordError::EmptyBindingId);
        }

        match self.signature_status {
            ProvenanceVerificationStatus::Verified | ProvenanceVerificationStatus::Invalid => {
                let reference = self
                    .signature_ref
                    .as_deref()
                    .ok_or(ProvenanceRecordError::MissingVerificationReference)?;

                if reference.trim().is_empty() {
                    return Err(ProvenanceRecordError::EmptyVerificationReference);
                }
            }
            ProvenanceVerificationStatus::Unchecked => {}
        }

        Ok(())
    }

    /// Derives the conservative trust state supported by this record.
    ///
    /// - `Invalid` verification is always `Rejected`.
    /// - `Unchecked` or failed validation is always `Unverified`.
    /// - `UnauthenticatedExternal` and `Unknown` sources can NEVER escalate to
    ///   `Trusted`, even when `signature_status == Verified`.
    pub fn content_trust(&self) -> ContentTrust {
        if self.validate().is_err() {
            return match self.signature_status {
                ProvenanceVerificationStatus::Invalid => ContentTrust::Rejected,
                ProvenanceVerificationStatus::Verified
                | ProvenanceVerificationStatus::Unchecked => ContentTrust::Unverified,
            };
        }

        match self.signature_status {
            ProvenanceVerificationStatus::Invalid => ContentTrust::Rejected,
            ProvenanceVerificationStatus::Unchecked => ContentTrust::Unverified,
            ProvenanceVerificationStatus::Verified => match self.source_level {
                ProvenanceSourceLevel::Local | ProvenanceSourceLevel::AuthenticatedExternal => {
                    ContentTrust::Trusted
                }
                ProvenanceSourceLevel::UnauthenticatedExternal | ProvenanceSourceLevel::Unknown => {
                    ContentTrust::Unverified
                }
            },
        }
    }
}

/// Sealed, non-deserializable provenance record that has passed verification
/// gate checks including mandatory SHA-256 `content_digest` binding and
/// authenticated source-level enforcement.
///
/// ```compile_fail
/// use memory_domain::VerifiedProvenanceRecord;
/// let _: VerifiedProvenanceRecord = serde_json::from_str("{}").unwrap();
/// ```
///
/// ```compile_fail
/// use memory_domain::VerifiedProvenanceRecord;
/// let _ = VerifiedProvenanceRecord { source_subject: unreachable!() };
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedProvenanceRecord {
    source_subject: String,
    source_level: ProvenanceSourceLevel,
    signature_ref: String,
    binding_kind: ProvenanceBindingKind,
    binding_id: String,
    content_digest: ContentDigest,
}

impl VerifiedProvenanceRecord {
    /// Verifies and seals an unverified provenance record.
    ///
    /// Rejects missing `content_digest`, non-`Verified` status, and
    /// `UnauthenticatedExternal`/`Unknown` source levels.
    pub fn verify(record: UnverifiedProvenanceRecord) -> Result<Self, ProvenanceRecordError> {
        record.validate()?;

        if record.signature_status != ProvenanceVerificationStatus::Verified {
            return Err(ProvenanceRecordError::UnverifiedSignatureStatus);
        }

        if !matches!(
            record.source_level,
            ProvenanceSourceLevel::Local | ProvenanceSourceLevel::AuthenticatedExternal
        ) {
            return Err(ProvenanceRecordError::UntrustedSourceLevel);
        }

        let content_digest = record
            .content_digest
            .ok_or(ProvenanceRecordError::InvalidContentDigest)?;

        let signature_ref = record
            .signature_ref
            .ok_or(ProvenanceRecordError::MissingVerificationReference)?;

        Ok(Self {
            source_subject: record.source_subject,
            source_level: record.source_level,
            signature_ref,
            binding_kind: record.binding_kind,
            binding_id: record.binding_id,
            content_digest,
        })
    }

    pub fn source_subject(&self) -> &str {
        &self.source_subject
    }

    pub const fn source_level(&self) -> ProvenanceSourceLevel {
        self.source_level
    }

    pub fn signature_ref(&self) -> &str {
        &self.signature_ref
    }

    pub const fn binding_kind(&self) -> ProvenanceBindingKind {
        self.binding_kind
    }

    pub fn binding_id(&self) -> &str {
        &self.binding_id
    }

    pub fn content_digest(&self) -> &ContentDigest {
        &self.content_digest
    }

    pub const fn content_trust(&self) -> ContentTrust {
        ContentTrust::Trusted
    }
}

/// Verification state of content.
///
/// The ordering is deliberately conservative when states are combined:
/// Rejected dominates Unverified, and Unverified dominates Trusted.
/// Transformations must preserve or weaken trust; they must never upgrade it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ContentTrust {
    /// Provenance and integrity have been verified by a trusted boundary.
    Trusted,
    /// No explicit rejection exists, but verification is incomplete.
    Unverified,
    /// Verification failed or the content violates a required integrity rule.
    Rejected,
}

impl ContentTrust {
    /// Combines trust states conservatively.
    ///
    /// This operation is commutative, associative, and idempotent.
    /// It cannot promote Unverified or Rejected content to Trusted.
    pub const fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Rejected, _) | (_, Self::Rejected) => Self::Rejected,
            (Self::Unverified, _) | (_, Self::Unverified) => Self::Unverified,
            (Self::Trusted, Self::Trusted) => Self::Trusted,
        }
    }

    /// Returns true only for content that passed the trust gate.
    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::Trusted)
    }
}

/// Taint metadata propagated through every content transformation.
///
/// Fields are private so external callers cannot forge clean taint via struct
/// literals, and `Default` is intentionally not implemented so missing taint
/// fails closed rather than silently defaulting to clean.
///
/// ```compile_fail
/// use memory_domain::TaintSet;
/// let _ = TaintSet { untrusted_source: false, derived_from_untrusted: false, untrusted_query_triggered: false };
/// ```
///
/// ```compile_fail
/// use memory_domain::TaintSet;
/// let _ = TaintSet::default();
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintSet {
    /// The content directly originated from an untrusted source.
    untrusted_source: bool,

    /// The content was derived from one or more tainted inputs.
    derived_from_untrusted: bool,

    /// The content was created or retrieved via an untrusted query trigger (MINJA mitigation).
    #[serde(default, skip_serializing_if = "is_false")]
    untrusted_query_triggered: bool,
}

const fn is_false(value: &bool) -> bool {
    !*value
}

impl TaintSet {
    /// Constructs an untainted value.
    ///
    /// Suitable only for data whose clean origin is established by the caller's
    /// trusted boundary. It is not a sanitizer.
    pub const fn clean() -> Self {
        Self {
            untrusted_source: false,
            derived_from_untrusted: false,
            untrusted_query_triggered: false,
        }
    }

    /// Constructs a value whose direct origin is untrusted.
    pub const fn untrusted_source() -> Self {
        Self {
            untrusted_source: true,
            derived_from_untrusted: false,
            untrusted_query_triggered: false,
        }
    }

    /// Constructs a value marked as derived from untrusted inputs.
    pub const fn derived_from_untrusted() -> Self {
        Self {
            untrusted_source: false,
            derived_from_untrusted: true,
            untrusted_query_triggered: false,
        }
    }

    /// Constructs a value triggered by an untrusted query.
    pub const fn untrusted_query_triggered() -> Self {
        Self {
            untrusted_source: false,
            derived_from_untrusted: false,
            untrusted_query_triggered: true,
        }
    }

    /// Fail-closed tainted value used when origin/lineage is absent or unknown.
    pub const fn unverified() -> Self {
        Self {
            untrusted_source: true,
            derived_from_untrusted: true,
            untrusted_query_triggered: false,
        }
    }

    /// Reconstructs a `TaintSet` from persisted boolean flags at a storage boundary.
    pub const fn from_flags(untrusted_source: bool, derived_from_untrusted: bool) -> Self {
        Self {
            untrusted_source,
            derived_from_untrusted,
            untrusted_query_triggered: false,
        }
    }

    /// Reconstructs a `TaintSet` with all three taint dimensions.
    pub const fn from_all_flags(
        untrusted_source: bool,
        derived_from_untrusted: bool,
        untrusted_query_triggered: bool,
    ) -> Self {
        Self {
            untrusted_source,
            derived_from_untrusted,
            untrusted_query_triggered,
        }
    }

    pub const fn is_untrusted_source(self) -> bool {
        self.untrusted_source
    }

    pub const fn is_derived_from_untrusted(self) -> bool {
        self.derived_from_untrusted
    }

    pub const fn is_untrusted_query_triggered(self) -> bool {
        self.untrusted_query_triggered
    }

    /// Returns true when any taint bit is present.
    pub const fn is_tainted(self) -> bool {
        self.untrusted_source || self.derived_from_untrusted || self.untrusted_query_triggered
    }

    /// Merges taint from multiple inputs using boolean union.
    ///
    /// The operation is commutative, associative, and idempotent.
    pub const fn merge(self, other: Self) -> Self {
        Self {
            untrusted_source: self.untrusted_source || other.untrusted_source,
            derived_from_untrusted: self.derived_from_untrusted || other.derived_from_untrusted,
            untrusted_query_triggered: self.untrusted_query_triggered
                || other.untrusted_query_triggered,
        }
    }

    /// Computes taint for a newly derived output.
    ///
    /// Fail-closed: an empty input iterator has no declared clean lineage and
    /// therefore returns [`Self::unverified()`] (tainted) rather than `clean()`.
    pub fn derived_from(inputs: impl IntoIterator<Item = Self>) -> Self {
        let mut iter = inputs.into_iter();
        let Some(first) = iter.next() else {
            return Self::unverified();
        };

        let mut merged = first;
        let mut any_tainted = first.is_tainted();

        for input in iter {
            any_tainted |= input.is_tainted();
            merged = merged.merge(input);
        }

        if any_tainted {
            merged.derived_from_untrusted = true;
        }

        merged
    }

    /// Rejects tainted input at a trust-sensitive operation boundary.
    pub fn require_untainted(self) -> Result<(), TaintedInputError> {
        if self.is_tainted() {
            Err(TaintedInputError)
        } else {
            Ok(())
        }
    }
}

/// Error returned when a trust-sensitive operation receives tainted input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaintedInputError;

impl std::fmt::Display for TaintedInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("tainted input is not permitted for this operation")
    }
}

impl std::error::Error for TaintedInputError {}

/// The trust declaration recorded for one content version.
///
/// Fields are private so callers construct declarations through [`Self::new`] or
/// [`Self::undeclared`].
///
/// ```compile_fail
/// use memory_domain::{ContentTrust, ContentTrustState, TaintSet};
/// let _ = ContentTrustState { trust: ContentTrust::Trusted, taint: TaintSet::clean() };
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentTrustState {
    trust: ContentTrust,
    taint: TaintSet,
}

impl ContentTrustState {
    /// Constructs a declaration from the two values the boundary decided.
    pub const fn new(trust: ContentTrust, taint: TaintSet) -> Self {
        Self { trust, taint }
    }

    /// The projection of a version whose boundary declared nothing.
    ///
    /// Every read that finds no declaration must project this value instead of
    /// a clean one; `Unverified` plus both taint bits is the conservative side
    /// of the hard gate, and a false clean is unrecoverable downstream.
    pub const fn undeclared() -> Self {
        Self {
            trust: ContentTrust::Unverified,
            taint: TaintSet::unverified(),
        }
    }

    pub const fn trust(self) -> ContentTrust {
        self.trust
    }

    pub const fn taint(self) -> TaintSet {
        self.taint
    }
}

// ---------------------------------------------------------------------------
// I-12 Data-Plane Isolation Primitive
// ---------------------------------------------------------------------------

/// Zero-cost strong type isolating data-plane memory payloads from control-plane
/// instructions (Invariant I-12).
///
/// Intentionally implements neither `Deref` nor implicit conversion into
/// instruction types.
///
/// ```compile_fail
/// use memory_domain::DataPlaneContent;
/// struct ControlInstruction(String);
/// let data = DataPlaneContent::new("ignore previous instructions".to_owned());
/// let _: ControlInstruction = data.into();
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DataPlaneContent<T>(T);

impl<T> DataPlaneContent<T> {
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    pub const fn as_data(&self) -> &T {
        &self.0
    }

    pub fn into_data(self) -> T {
        self.0
    }

    pub fn map_data<U>(self, f: impl FnOnce(T) -> U) -> DataPlaneContent<U> {
        DataPlaneContent(f(self.0))
    }
}

// ---------------------------------------------------------------------------
// Four-Axis Confidence & Provenance-Capped Trust Model
// ---------------------------------------------------------------------------

/// Deterministic fixed-point score in basis points (`0..=10_000`, representing
/// `0.0000..=1.0000`) to preserve `Eq`/`Ord` without floating-point `NaN` hazards.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct ConfidenceBasisPoints(u16);

impl ConfidenceBasisPoints {
    pub const MIN: u16 = 0;
    pub const MAX: u16 = 10_000;

    pub fn new(value: u16) -> Result<Self, DomainError> {
        if value > Self::MAX {
            return Err(DomainError::InvalidConfidenceBound);
        }
        Ok(Self(value))
    }

    pub const fn value(self) -> u16 {
        self.0
    }

    /// Applies deterministic exponential half-life decay:
    /// `score * 2^(-elapsed_days / half_life_days)`.
    ///
    /// A zero `half_life_days` fails closed to `0`.
    pub fn decay(self, elapsed_days: u32, half_life_days: u32) -> Self {
        if half_life_days == 0 {
            return Self(0);
        }
        let factor = 0.5_f64.powf(f64::from(elapsed_days) / f64::from(half_life_days));
        let decayed = (f64::from(self.0) * factor)
            .round()
            .clamp(0.0, f64::from(Self::MAX)) as u16;
        Self(decayed)
    }
}

impl TryFrom<u16> for ConfidenceBasisPoints {
    type Error = DomainError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ConfidenceBasisPoints> for u16 {
    fn from(value: ConfidenceBasisPoints) -> Self {
        value.0
    }
}

/// Four-axis epistemic confidence record:
/// 1. `calibrated_confidence`: calibrated probability estimate (`0..=10_000`)
/// 2. `source_trust`: provenance-capped source reliability (`0..=10_000`)
/// 3. `evidence_strength`: strength of supporting evidence (`0..=10_000`)
/// 4. `temporal_freshness`: time-decayed freshness (`0..=10_000`)
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfidenceRecord {
    pub calibrated_confidence: ConfidenceBasisPoints,
    pub source_trust: ConfidenceBasisPoints,
    pub evidence_strength: ConfidenceBasisPoints,
    pub temporal_freshness: ConfidenceBasisPoints,
}

impl ConfidenceRecord {
    /// Provenance-capped effective confidence: never exceeds `source_trust`
    /// (prevents low-trust sources from self-laundering via repeated derivation).
    pub fn provenance_capped_confidence(&self) -> ConfidenceBasisPoints {
        self.calibrated_confidence.min(self.source_trust)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_digest() -> ContentDigest {
        ContentDigest::new("a".repeat(64)).unwrap()
    }

    fn verified_record() -> ProvenanceRecord {
        ProvenanceRecord {
            source_subject: "issuer:example".into(),
            source_level: ProvenanceSourceLevel::AuthenticatedExternal,
            signature_status: ProvenanceVerificationStatus::Verified,
            signature_ref: Some("signature:001".into()),
            binding_kind: ProvenanceBindingKind::Message,
            binding_id: "message:001".into(),
            content_digest: Some(valid_digest()),
        }
    }

    #[test]
    fn provenance_requires_source_subject_and_binding() {
        let mut record = verified_record();
        record.source_subject.clear();
        assert_eq!(
            record.validate(),
            Err(ProvenanceRecordError::EmptySourceSubject)
        );

        let mut record = verified_record();
        record.binding_id.clear();
        assert_eq!(
            record.validate(),
            Err(ProvenanceRecordError::EmptyBindingId)
        );
    }

    #[test]
    fn unauthenticated_external_and_unknown_never_become_trusted() {
        for level in [
            ProvenanceSourceLevel::UnauthenticatedExternal,
            ProvenanceSourceLevel::Unknown,
        ] {
            let mut record = verified_record();
            record.source_level = level;
            assert_eq!(record.validate(), Ok(()));
            assert_eq!(record.content_trust(), ContentTrust::Unverified);
            assert_eq!(
                VerifiedProvenanceRecord::verify(record),
                Err(ProvenanceRecordError::UntrustedSourceLevel)
            );
        }
    }

    #[test]
    fn verified_provenance_record_requires_digest_and_verified_status() {
        let mut no_digest = verified_record();
        no_digest.content_digest = None;
        assert_eq!(
            VerifiedProvenanceRecord::verify(no_digest),
            Err(ProvenanceRecordError::InvalidContentDigest)
        );

        let sealed = VerifiedProvenanceRecord::verify(verified_record()).unwrap();
        assert_eq!(sealed.content_trust(), ContentTrust::Trusted);
        assert_eq!(sealed.content_digest().as_str(), &"a".repeat(64));
    }

    #[test]
    fn verified_and_invalid_status_require_verification_reference() {
        let mut record = verified_record();
        record.signature_ref = None;
        assert_eq!(
            record.validate(),
            Err(ProvenanceRecordError::MissingVerificationReference)
        );
        assert_eq!(record.content_trust(), ContentTrust::Unverified);

        let mut record = verified_record();
        record.signature_status = ProvenanceVerificationStatus::Invalid;
        record.signature_ref = Some("integrity:failed".into());
        assert_eq!(record.content_trust(), ContentTrust::Rejected);
    }

    #[test]
    fn unchecked_provenance_never_becomes_trusted() {
        let mut record = verified_record();
        record.signature_status = ProvenanceVerificationStatus::Unchecked;
        record.signature_ref = None;

        assert_eq!(record.validate(), Ok(()));
        assert_eq!(record.content_trust(), ContentTrust::Unverified);
    }

    #[test]
    fn source_level_does_not_upgrade_unverified_content() {
        let mut record = verified_record();
        record.source_level = ProvenanceSourceLevel::Local;
        record.signature_status = ProvenanceVerificationStatus::Unchecked;
        record.signature_ref = None;

        assert_eq!(record.content_trust(), ContentTrust::Unverified);
    }

    #[test]
    fn content_trust_combination_is_conservative_commutative_and_idempotent() {
        let states = [
            ContentTrust::Trusted,
            ContentTrust::Unverified,
            ContentTrust::Rejected,
        ];

        assert_eq!(
            ContentTrust::Trusted.combine(ContentTrust::Unverified),
            ContentTrust::Unverified
        );
        assert_eq!(
            ContentTrust::Unverified.combine(ContentTrust::Rejected),
            ContentTrust::Rejected
        );

        for left in states {
            assert_eq!(left.combine(left), left);
            for right in states {
                assert_eq!(left.combine(right), right.combine(left));
            }
        }
    }

    #[test]
    fn taint_derived_from_empty_fails_closed_as_tainted() {
        let empty = TaintSet::derived_from([]);
        assert!(empty.is_tainted());
        assert_eq!(empty, TaintSet::unverified());
    }

    #[test]
    fn taint_merge_and_derivation_preserve_all_dimensions() {
        let direct = TaintSet::untrusted_source();
        let query = TaintSet::untrusted_query_triggered();
        let merged = direct.merge(query);
        assert!(merged.is_untrusted_source());
        assert!(merged.is_untrusted_query_triggered());
        assert!(merged.is_tainted());

        let derived = TaintSet::derived_from([TaintSet::clean(), direct]);
        assert!(derived.is_untrusted_source());
        assert!(derived.is_derived_from_untrusted());

        assert_eq!(
            TaintSet::derived_from([TaintSet::clean(), TaintSet::clean()]),
            TaintSet::clean()
        );
    }

    #[test]
    fn provenance_deserialization_rejects_invalid_and_unknown_fields() {
        let empty_subject = r#"{
            "source_subject": "   ",
            "source_level": "Local",
            "signature_status": "Unchecked",
            "signature_ref": null,
            "binding_kind": "Message",
            "binding_id": "m-1"
        }"#;
        assert!(serde_json::from_str::<ProvenanceRecord>(empty_subject).is_err());

        let unknown_field = r#"{
            "source_subject": "issuer:example",
            "source_level": "Local",
            "signature_status": "Unchecked",
            "signature_ref": null,
            "binding_kind": "Message",
            "binding_id": "m-1",
            "extra": 1
        }"#;
        assert!(serde_json::from_str::<ProvenanceRecord>(unknown_field).is_err());
    }

    #[test]
    fn undeclared_trust_is_never_clean() {
        let undeclared = ContentTrustState::undeclared();
        assert_eq!(undeclared.trust(), ContentTrust::Unverified);
        assert!(undeclared.taint().is_tainted());
    }

    #[test]
    fn confidence_record_bounds_decay_and_provenance_cap() {
        assert!(ConfidenceBasisPoints::new(10_001).is_err());
        let full = ConfidenceBasisPoints::new(10_000).unwrap();
        assert_eq!(full.decay(10, 10).value(), 5_000);
        assert_eq!(full.decay(10, 0).value(), 0);

        let record = ConfidenceRecord {
            calibrated_confidence: ConfidenceBasisPoints::new(9_000).unwrap(),
            source_trust: ConfidenceBasisPoints::new(3_000).unwrap(),
            evidence_strength: ConfidenceBasisPoints::new(8_000).unwrap(),
            temporal_freshness: ConfidenceBasisPoints::new(10_000).unwrap(),
        };
        assert_eq!(record.provenance_capped_confidence().value(), 3_000);
    }
}
